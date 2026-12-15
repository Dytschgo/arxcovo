//! Native transport fixtures. The process and socket evidence comes from
//! Linux. The fixtures supply synthetic manager/account-view pins only.
use super::super::{
    Checked, Custody, Managed, Manager, Runtime, Sample, Session, Step, Stop, View, codec,
    tests as exchange,
};
use super::*;
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage};
use std::{
    io::{self, IoSlice, Read, Write},
    mem::MaybeUninit,
    process::{Child, Command, Stdio},
};

const FIXTURE_MODE: &str = "ARX_ACCOUNT_TRANSPORT_TEST_MODE";
const FIXTURE_SOCKET: &str = "ARX_ACCOUNT_TRANSPORT_TEST_SOCKET";
const COMPLETED: &[u8] = b"ARX_NATIVE_FIXTURE_DONE\n";

fn deadline() -> Ns {
    Monotonic.now().unwrap() + 10_000_000_000
}

#[test]
fn a_stream_fault_wins_over_exit_and_deadline_even_when_writable() {
    for fault in [PollFlags::HUP, PollFlags::ERR, PollFlags::NVAL] {
        for until in [0, deadline()] {
            let seen = PollFlags::OUT | fault;
            assert!(readiness(seen, PollFlags::IN, PollFlags::OUT, false, until).is_err());
        }
    }
}

fn address() -> (String, SocketAddrUnix) {
    let suffix = hex::encode(
        NativeKernel::candidate()
            .unwrap()
            .challenge(deadline())
            .unwrap(),
    );
    let name = format!("arx-proof-{suffix}");
    let address = SocketAddrUnix::new_abstract_name(name.as_bytes()).unwrap();
    (name, address)
}

fn command(mode: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    let (_, suite) = module_path!().split_once("::").unwrap();
    command
        .arg("--exact")
        .arg(format!("{suite}::native_process_fixture"))
        .env(FIXTURE_MODE, mode);
    command
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn native_process_fixture() {
    let Ok(mode) = std::env::var(FIXTURE_MODE) else {
        return;
    };
    assert!(!geteuid().is_root());
    if mode == "inherited-socket" {
        assert_eq!(
            net::send(io::stdin(), b"writer", SendFlags::NOSIGNAL).unwrap(),
            6
        );
        return;
    }

    let name = std::env::var(FIXTURE_SOCKET).unwrap();
    let address = SocketAddrUnix::new_abstract_name(name.as_bytes()).unwrap();
    let mut kernel = NativeKernel::candidate_at(address);
    let until = deadline();
    let conn = kernel.open(Role::Candidate, until).unwrap();
    let socket = &conn.socket;
    match mode.as_str() {
        "request" | "extra" | "empty" => {
            let call = codec::Call {
                deadline_ns: until,
                ..exchange::CALL
            };
            let request = codec::encode_request(call, Monotonic.now().unwrap()).unwrap();
            assert_eq!(
                kernel.send_record(socket, &request, until).unwrap(),
                request.len()
            );
            if mode != "request" {
                let extra: &[u8] = if mode == "empty" { b"" } else { b"extra" };
                assert_eq!(
                    net::send(&socket.fd, extra, SendFlags::NOSIGNAL).unwrap(),
                    extra.len()
                );
            }
            kernel.shutdown_write(socket, until).unwrap();
            if mode == "request" {
                let mut payload = [0; 32];
                let answer = kernel.recv(socket, &mut payload, until).unwrap();
                let snapshot = kernel.socket(socket, until).unwrap();
                assert!(answer.kind == ReadKind::Packet && answer.clean() && answer.controls == 2);
                assert_eq!(&payload[..answer.bytes], b"reply");
                assert!(answer.credentials == Some(snapshot.peer));
                let sender = answer.sender.unwrap();
                assert!(
                    kernel
                        .live(&sender, until)
                        .unwrap()
                        .matches(snapshot.peer, snapshot.peer_pidfs)
                );
                assert!(kernel.recv(socket, &mut [0; 1], until).unwrap().end());
                io::stdout().write_all(COMPLETED).unwrap();
            }
        }
        "oversized" => {
            let record = [1; codec::MAX_REQUEST + 1];
            assert_eq!(
                kernel.send_record(socket, &record, until).unwrap(),
                record.len()
            );
            kernel.shutdown_write(socket, until).unwrap();
        }
        "substitute" => {
            let status = command("inherited-socket")
                .stdin(Stdio::from(socket.fd.try_clone().unwrap()))
                .status()
                .unwrap();
            assert!(status.success());
            kernel.shutdown_write(socket, until).unwrap();
        }
        "close" => {
            io::stdin().read_exact(&mut [0]).unwrap();
            drop(conn);
            io::stdout().write_all(COMPLETED).unwrap();
        }
        "silent" => {}
        _ => panic!("unknown transport fixture"),
    }
    // Keep the original task and socket alive until the parent finishes its
    // checks. Test cleanup also closes this pipe if the parent fails early.
    let _ = io::stdin().read(&mut [0; 1]);
}

fn listener_and_child(mode: &str) -> (NativeKernel, Running) {
    let (name, address) = address();
    let kernel = NativeKernel::listen_at(&address).unwrap();
    let child = Running(
        command(mode)
            .env(FIXTURE_SOCKET, name)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    (kernel, child)
}

fn fixture(mode: &str) -> (NativeKernel, Running, Connected<Connection, Pidfd>, Ns) {
    let (mut kernel, child) = listener_and_child(mode);
    let until = deadline();
    let conn = kernel.open(Role::Service, until).unwrap();
    let socket = kernel.socket(&conn.socket, until).unwrap();
    assert_eq!(socket.peer.pid, child.0.id());
    assert!(socket.local.uid != 0 && socket.peer.uid == socket.local.uid);
    assert!(socket.local.gid != 0 && socket.peer.gid == socket.local.gid);
    assert!(socket.passcred && socket.passpidfd && socket.cookie != 0);
    assert!(
        kernel
            .live(&conn.original, until)
            .unwrap()
            .matches(socket.peer, socket.peer_pidfs)
    );
    (kernel, child, conn, until)
}

fn supported() -> bool {
    let (a, _b) = net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, FLAGS, None).unwrap();
    let feature = credential_delivery(&a).and_then(|()| uapi::peer_pidfd(&a));
    let unsupported = match feature {
        Ok(pidfd) => {
            if uapi::is_pidfs(fstatfs(&pidfd).unwrap().f_type) {
                match uapi::task_info(pidfd.as_fd()) {
                    Ok(_) => false,
                    Err(Errno::NOTTY | Errno::INVAL | Errno::NOSYS) => true,
                    Err(error) => panic!("unexpected pidfd ioctl failure {error}"),
                }
            } else {
                true
            }
        }
        Err(Errno::NOPROTOOPT | Errno::OPNOTSUPP | Errno::NOSYS) => true,
        Err(error) => panic!("unexpected pidfd socket option failure {error}"),
    };
    if unsupported {
        let (_, address) = address();
        // Keep a raw listener present even if enabling the required options
        // fails. The candidate must still refuse instead of downgrading.
        let listener =
            net::socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, FLAGS, None).unwrap();
        net::bind(&listener, &address).unwrap();
        net::listen(&listener, 1).unwrap();
        let mut kernel = NativeKernel::candidate_at(address);
        assert!(kernel.open(Role::Candidate, deadline()).is_err());
        eprintln!(
            "Kernel refused native account transport because required pidfd evidence is unavailable"
        );
    }
    !unsupported
}

fn ordinary_supported() -> bool {
    if !supported() {
        return false;
    }
    if geteuid().is_root() || getegid().is_root() {
        eprintln!("Native account transport subprocess fixtures require an ordinary UID and GID");
        return false;
    }
    true
}

struct FixtureEvidence {
    peer: FileId,
    managed: Managed,
}

impl Manager<Pidfd> for FixtureEvidence {
    fn observe(&mut self, original: &Pidfd, until: Ns) -> Observation<Managed> {
        assert!(original.id(until)? == self.peer);
        Ok(self.managed.clone())
    }
}

struct FixtureView(FileId);

impl Custody<Pidfd> for FixtureView {
    // This stepped fixture has no external watchdog. It must not qualify
    // a full service invocation that requires one.
    fn limit(&mut self, _: Ns) -> Observation<()> {
        Err(Missing)
    }

    fn sample(&mut self, _: Step, _: Ns) -> Observation<Sample<'_>> {
        Err(Missing)
    }

    fn observe(&mut self, original: Option<&Pidfd>, until: Ns) -> Observation<View<'_>> {
        if let Some(original) = original {
            assert!(original.id(until)? == self.0);
        }
        Ok(exchange::VIEW)
    }
}

#[test]
fn native_process_records_reach_exchange_checks() {
    if !ordinary_supported() {
        return;
    }
    for (mode, expected) in [
        ("request", Ok(())),
        ("extra", Err(Stop::Frame)),
        ("empty", Err(Stop::Frame)),
        ("oversized", Err(Stop::Frame)),
        ("substitute", Err(Stop::Peer)),
    ] {
        let (mut kernel, mut child, conn, until) = fixture(mode);
        let socket = kernel.socket(&conn.socket, until).unwrap();
        let pins = exchange::pins();
        let manager = FixtureEvidence {
            peer: socket.peer_pidfs,
            managed: Managed {
                epoch: pins.view.epoch,
                bus_id: pins.bus_id,
                owner: pins.owner.clone(),
                unit: pins.candidate.clone(),
                invocation: [1; 16],
                active: true,
                running: true,
                main: socket.peer,
            },
        };
        let mut rt = Runtime::fresh_boot(
            Role::Service,
            pins,
            kernel,
            manager,
            FixtureView(socket.peer_pidfs),
            Monotonic,
        )
        .unwrap();

        // Exercise the settled packet and tail checks in a stepped session.
        // These subprocesses share a fixture UID. Runtime::begin retains its
        // separate-role UID gate, which is tested below.
        let mut session = Session {
            rt: &mut rt,
            conn,
            socket,
            until,
            managed: None,
        };
        let result: Checked<()> = (|| {
            let mut buf = [0; codec::MAX_REQUEST];
            let n = session.packet(&mut buf)?;
            let call = codec::decode_request(&buf[..n], exchange::EPOCH, Monotonic.now().unwrap())?;
            assert_eq!(call.login, exchange::CALL.login);
            assert_eq!(call.challenge, exchange::CALL.challenge);
            session.end()?;
            session.send(b"reply", 5)?;
            Ok(())
        })();
        assert_eq!(result, expected, "{mode}");
        if result.is_ok() {
            await_completion(&mut child, &session.conn.original, until);
        }
    }
    eprintln!("Native account transport completed all five subprocess exchanges");
}

fn await_completion(child: &mut Running, original: &Pidfd, until: Ns) {
    let output: OwnedFd = child.0.stdout.take().unwrap().into();
    let mut bytes = Vec::new();
    while !bytes
        .windows(COMPLETED.len())
        .any(|window| window == COMPLETED)
    {
        ready(&output, PollFlags::IN, Some(original), false, until).unwrap();
        let mut chunk = [0; 128];
        let size = rustix::io::read(&output, &mut chunk).unwrap();
        assert!(size > 0 && bytes.len() < 4096);
        bytes.extend_from_slice(&chunk[..size]);
    }
}

#[test]
fn native_full_close_with_live_peer_refuses_before_local_shutdown() {
    if !ordinary_supported() {
        return;
    }
    let (mut kernel, mut child, conn, until) = fixture("close");
    child.0.stdin.as_mut().unwrap().write_all(b"x").unwrap();
    await_completion(&mut child, &conn.original, until);
    assert!(kernel.live(&conn.original, until).is_ok());
    assert!(kernel.socket(&conn.socket, until).is_err());
    assert!(kernel.recv(&conn.socket, &mut [0; 1], until).is_err());
}

#[test]
fn native_exchange_refuses_roles_with_the_same_uid() {
    if !ordinary_supported() {
        return;
    }
    let (kernel, _child) = listener_and_child("silent");
    let pins = exchange::pins();
    let manager = FixtureEvidence {
        peer: FileId { dev: 0, ino: 0 },
        managed: Managed {
            epoch: pins.view.epoch,
            bus_id: pins.bus_id,
            owner: pins.owner.clone(),
            unit: pins.candidate.clone(),
            invocation: [1; 16],
            active: true,
            running: true,
            main: local_credentials(),
        },
    };
    let mut rt = Runtime::fresh_boot(
        Role::Service,
        pins,
        kernel,
        manager,
        FixtureView(FileId { dev: 0, ino: 0 }),
        Monotonic,
    )
    .unwrap();
    assert!(matches!(
        rt.begin(Role::Service, deadline()),
        Err(Stop::Peer)
    ));
}

#[test]
fn native_deadline_and_original_exit_refuse() {
    if !ordinary_supported() {
        return;
    }
    let (mut kernel, mut child, conn, until) = fixture("silent");
    let short = Monotonic.now().unwrap() + 50_000_000;
    assert!(kernel.recv(&conn.socket, &mut [0; 1], short).is_err());
    assert!(Monotonic.now().unwrap() >= short);
    assert!(kernel.challenge(short).is_err());

    child.0.kill().unwrap();
    let mut exited = [PollFd::new(&conn.original, PollFlags::IN)];
    assert_eq!(
        poll(&mut exited, Some(&remaining(until).unwrap())).unwrap(),
        1
    );
    child.0.wait().unwrap();
    assert!(kernel.live(&conn.original, until).is_err());
    assert!(kernel.socket(&conn.socket, until).is_err());
}

#[test]
fn native_rejects_extra_descriptors_even_when_controls_are_truncated() {
    if !supported() {
        return;
    }
    let (receiver, sender) =
        net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, FLAGS, None).unwrap();
    credential_delivery(&receiver).unwrap();
    for count in [1, 12] {
        let (read, write) = rustix::pipe::pipe().unwrap();
        let mut controls = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(12))];
        let mut buffer = SendAncillaryBuffer::new(&mut controls);
        let rights = vec![write.as_fd(); count];
        assert!(buffer.push(SendAncillaryMessage::ScmRights(&rights)));
        net::sendmsg(
            &sender,
            &[IoSlice::new(b"x")],
            &mut buffer,
            SendFlags::NOSIGNAL,
        )
        .unwrap();
        drop(write);
        let record = uapi::receive(&receiver, &mut [0; 1]).unwrap();
        assert!(record.unexpected);
        assert_eq!(record.control_truncated, count > 1);
        if count == 1 {
            let sender = record.sender.as_ref().unwrap();
            assert!(fcntl_getfd(sender).unwrap().contains(FdFlags::CLOEXEC));
        }
        drop(record);
        // EOF proves no copy of the sent pipe writer is still installed.
        let mut fds = [PollFd::new(&read, PollFlags::IN)];
        assert_eq!(poll(&mut fds, Some(&Timespec::default())).unwrap(), 1);
        assert_eq!(rustix::io::read(&read, &mut [0; 1]).unwrap(), 0);
    }
}

#[test]
fn native_non_pidfd_never_authenticates() {
    let (fd, _) = rustix::pipe::pipe().unwrap();
    let mut kernel = NativeKernel::candidate().unwrap();
    assert!(kernel.live(&Pidfd(Arc::new(fd)), deadline()).is_err());
}
