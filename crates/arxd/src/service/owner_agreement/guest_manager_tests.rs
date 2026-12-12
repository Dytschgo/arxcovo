//! Private Linux stream contract only. No system bus, deployed unit, account
//! lookup or guest qualification. The fixture must receive the original pidfd.
use super::{
    super::{super::transport_uapi as uapi, tests::pins},
    *,
};
use crate::service::native::owner_handles::Object;
use rustix::{
    fs::fstat,
    io::Errno,
    net::{
        self, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags,
    },
    process::{getegid, geteuid},
};
use std::{
    io::{IoSlice, IoSliceMut, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    thread,
    time::Duration,
};
use wire::{DRIVER, DRIVER_PATH, finish, number_field, string, text_field};

const CLIENT: &str = ":1.72";
const OWNER: &str = ":1.0";

fn deadline() -> Ns {
    Monotonic.now().unwrap() + 5_000_000_000
}

fn pair() -> (OwnedFd, UnixStream) {
    let (client, server) = UnixStream::pair().unwrap();
    client.set_nonblocking(true).unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    server
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    (client.into(), server)
}

fn backing() -> Backing {
    let v = pins().view;
    Backing {
        epoch: v.epoch,
        policy: v.policy,
        image: [18; 32],
        objects: [3, 4, 1, 2].map(|ino| Object {
            dev: 1,
            ino,
            mount: 1,
        }),
    }
}

fn expect(server: &mut UnixStream, bytes: &[u8]) {
    let mut actual = vec![0; bytes.len()];
    server.read_exact(&mut actual).unwrap();
    assert_eq!(actual, bytes);
}

fn external(server: &mut UnixStream) {
    let uid = hex::encode(geteuid().as_raw().to_string());
    expect(server, format!("\0AUTH EXTERNAL {uid}\r\n").as_bytes());
    server
        .write_all(b"OK 11223344556677889900aabbccddeeff\r\n")
        .unwrap();
    expect(server, b"NEGOTIATE_UNIX_FD\r\n");
}

fn request(
    server: &mut UnixStream,
    serial: u32,
    method: &str,
    original: Option<FileId>,
) -> Vec<u8> {
    let mut header = [0; 16];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut controls = RecvAncillaryBuffer::new(&mut space);
    let msg = net::recvmsg(
        &*server,
        &mut [IoSliceMut::new(&mut header)],
        &mut controls,
        RecvFlags::CMSG_CLOEXEC,
    )
    .unwrap();
    assert!(
        !msg.flags
            .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC)
    );
    assert!(msg.bytes > 0);
    let mut ids = Vec::new();
    for control in controls.drain() {
        let RecvAncillaryMessage::ScmRights(rights) = control else {
            panic!()
        };
        for fd in rights {
            let stat = fstat(&fd).unwrap();
            ids.push(FileId {
                dev: stat.st_dev,
                ino: stat.st_ino,
            });
        }
    }
    assert!(ids.into_iter().eq(original));
    server.read_exact(&mut header[msg.bytes..]).unwrap();
    assert_eq!(header[..4], [b'l', 1, 2, 1]);
    assert_eq!(header[8..12], serial.to_le_bytes());
    let fields = u32::from_le_bytes(header[12..16].try_into().unwrap()) as usize;
    let count = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
    assert!(fields < wire::MAX && count < wire::MAX);
    let mut names = vec![0; fields.next_multiple_of(8)];
    server.read_exact(&mut names).unwrap();
    let has = |value: &str| names.windows(value.len()).any(|w| w == value.as_bytes());
    assert!(has(method));
    if matches!(method, "GetUnitByPIDFD" | "Get") {
        assert!(has(OWNER));
    } else {
        assert!(has(DRIVER));
    }
    if original.is_some() {
        assert!(names.ends_with(b"\x09\x01u\0\x01\0\0\0"));
    }
    let mut body = vec![0; count];
    server.read_exact(&mut body).unwrap();
    body
}

fn reply(server: &mut UnixStream, serial: u32, sender: &str, signature: &str, body: &[u8]) {
    let mut out = vec![0; 16];
    out[..4].copy_from_slice(&[b'l', 2, 1, 1]);
    number_field(&mut out, 5, serial);
    text_field(&mut out, 6, CLIENT);
    text_field(&mut out, 7, sender);
    text_field(&mut out, 8, signature);
    let bytes = finish(out, serial + 1, body);
    server.write_all(&bytes[..7]).unwrap();
    server.write_all(&bytes[7..]).unwrap();
}

fn name(server: &mut UnixStream, serial: u32, value: &str) {
    let mut body = Vec::new();
    string(&mut body, value);
    reply(server, serial, DRIVER, "s", &body);
}

fn hello(server: &mut UnixStream) {
    external(server);
    server.write_all(b"AGREE_UNIX_FD\r\n").unwrap();
    expect(server, b"BEGIN\r\n");
    assert!(request(server, 1, "Hello", None).is_empty());
    name(server, 1, CLIENT);
    let mut acquired = vec![0; 16];
    acquired[..4].copy_from_slice(&[b'l', 4, 1, 1]);
    text_field(&mut acquired, 1, DRIVER_PATH);
    text_field(&mut acquired, 2, DRIVER);
    text_field(&mut acquired, 3, "NameAcquired");
    text_field(&mut acquired, 6, CLIENT);
    text_field(&mut acquired, 7, DRIVER);
    text_field(&mut acquired, 8, "s");
    let mut body = Vec::new();
    string(&mut body, CLIENT);
    server.write_all(&finish(acquired, 3, &body)).unwrap();
}

fn owner(server: &mut UnixStream, serial: u32, value: &str) {
    let body = request(server, serial, "GetNameOwner", None);
    assert_eq!(wire::single_string(&body).unwrap(), SYSTEMD);
    name(server, serial, value);
}

fn identify(server: &mut UnixStream, pid: u32) {
    hello(server);
    assert!(request(server, 2, "GetId", None).is_empty());
    name(server, 2, &hex::encode(pins().bus_id));
    owner(server, 3, OWNER);
    let body = request(server, 4, "GetConnectionUnixProcessID", None);
    assert_eq!(wire::single_string(&body).unwrap(), OWNER);
    reply(server, 4, DRIVER, "u", &pid.to_le_bytes());
    if pid != 1 {
        return;
    }
    let body = request(server, 5, "GetConnectionUnixUser", None);
    assert_eq!(wire::single_string(&body).unwrap(), OWNER);
    reply(server, 5, DRIVER, "u", &[0; 4]);
    owner(server, 6, OWNER);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Valid,
    Sibling,
    RecycledUid,
    Unloaded,
    Restart,
    NewOwner,
    Drift,
    MissingEvidence,
}

fn observe(server: &mut UnixStream, case: Case, task: super::super::Task) {
    let unit = pins().service;
    owner(server, 7, OWNER);
    for serial in 8..=17 {
        if serial == 8 || serial == 16 {
            assert_eq!(
                request(server, serial, "GetUnitByPIDFD", Some(task.pidfs)),
                [0; 4]
            );
            let mut body = Vec::new();
            string(&mut body, &unit.object);
            string(&mut body, &unit.id);
            body.resize(body.len().next_multiple_of(4), 0);
            body.extend(16u32.to_le_bytes());
            let changed = serial == 16 && case == Case::Restart;
            body.extend([if changed { 6 } else { 5 }; 16]);
            reply(server, serial, OWNER, "osay", &body);
            if changed {
                return;
            }
        } else if serial == 17 {
            owner(
                server,
                serial,
                if case == Case::NewOwner {
                    ":1.8"
                } else {
                    OWNER
                },
            );
        } else {
            let mut body = Vec::new();
            let (interface, key, value) = match serial {
                9 => (
                    UNIT,
                    "LoadState",
                    if case == Case::Unloaded {
                        "error"
                    } else {
                        "loaded"
                    },
                ),
                10 => (UNIT, "ActiveState", "active"),
                11 => (UNIT, "SubState", "running"),
                12 => (SERVICE, "Type", "exec"),
                13 => (SERVICE, "MainPID", ""),
                14 => (SERVICE, "UID", ""),
                _ => (SERVICE, "GID", ""),
            };
            string(&mut body, interface);
            string(&mut body, key);
            assert_eq!(request(server, serial, "Get", None), body);
            let mut variant = Vec::new();
            if !value.is_empty() {
                variant.extend([1, b's', 0]);
                string(&mut variant, value);
            } else {
                variant.extend([1, b'u', 0, 0]);
                let n = match serial {
                    13 => task.pid + u32::from(case == Case::Sibling),
                    14 => task.uids[0] ^ u32::from(case == Case::RecycledUid),
                    _ => task.gids[0],
                };
                variant.extend(n.to_le_bytes());
            }
            reply(server, serial, OWNER, "v", &variant);
            if matches!(
                (serial, case),
                (9, Case::Unloaded) | (13, Case::Sibling) | (14, Case::RecycledUid)
            ) {
                return;
            }
        }
    }
}

struct Witness(Case, usize);
impl Measurement for Witness {
    fn measure(&mut self, original: &Pidfd, until: Ns) -> Observation<Launch> {
        self.1 += 1;
        require(self.0 != Case::MissingEvidence)?;
        let backing = backing();
        let mut definition = pins().service.definition;
        if self.0 == Case::Drift && self.1 == 2 {
            definition[0] ^= 1
        }
        Ok(Launch {
            backing,
            definition,
            peer: Peer {
                role: Role::Service,
                epoch: backing.epoch,
                launch: pins().view.service_launch,
                policy: backing.policy,
                pidfs: original.live(until)?.pidfs,
                invocation: [if self.1 > 2 { 6 } else { 5 }; 16],
            },
        })
    }
}

fn enrolled() -> Enrollment {
    Enrollment::peer(Role::Candidate, &pins(), backing()).unwrap()
}

#[test]
fn original_handle_and_live_state_are_both_required() {
    if geteuid().is_root() || getegid().is_root() {
        eprintln!("Manager peer contract needs ordinary credentials");
        return;
    }
    let (socket, _remote) = pair();
    let fd = match uapi::peer_pidfd(&socket) {
        Ok(fd) => fd,
        Err(Errno::NOPROTOOPT | Errno::OPNOTSUPP | Errno::NOSYS) => {
            assert!(Pidfd::from_peer(&socket, deadline()).is_err());
            eprintln!("Manager peer contract refused without SO_PEERPIDFD");
            return;
        }
        Err(e) => panic!("unexpected peer pidfd error {e}"),
    };
    let original = Pidfd::from_peer(&socket, deadline()).unwrap();
    if !uapi::is_pidfs(rustix::fs::fstatfs(&fd).unwrap().f_type)
        || matches!(
            uapi::task_info(fd.as_fd()),
            Err(Errno::NOTTY | Errno::INVAL | Errno::NOSYS)
        )
    {
        assert!(original.live(deadline()).is_err());
        eprintln!("Manager peer contract refused without live pidfs identity");
        return;
    }
    let task = original.live(deadline()).unwrap();
    for case in [
        Case::Valid,
        Case::Sibling,
        Case::RecycledUid,
        Case::Unloaded,
        Case::Restart,
        Case::NewOwner,
        Case::Drift,
        Case::MissingEvidence,
    ] {
        let (client, mut server) = pair();
        let worker = thread::spawn(move || {
            identify(&mut server, 1);
            if case != Case::MissingEvidence {
                observe(&mut server, case, task)
            }
            // Never let POLLHUP be the reason for an expected rejection.
            assert_eq!(server.read(&mut [0]).unwrap(), 0);
        });
        let until = deadline();
        let bus = Bus::authenticate(client, until).unwrap();
        let mut manager = GuestManager::start(enrolled(), bus, Witness(case, 0), until).unwrap();
        let result = manager.observe(&original, until);
        if case == Case::Valid {
            let seen = result.unwrap();
            assert!(
                seen.main.pid == task.pid
                    && seen.unit == pins().service
                    && seen.invocation == [5; 16]
                    && seen.running
                    && seen.active
            );
            assert_eq!(manager.measurement.1, 2);
            // Same credentials and original fd but a successor invocation
            // between calls must fail before any further bus traffic.
            assert!(manager.observe(&original, until).is_err());
            assert_eq!(manager.measurement.1, 3);
        } else {
            assert!(result.is_err());
            assert!(manager.observe(&original, until).is_err());
        }
        drop(manager);
        worker.join().unwrap();
    }
    eprintln!("Manager peer contract completed all eight private-channel cases");
}

#[test]
fn no_connection_after_deadline_and_no_fallback_on_missing_fd_negotiation() {
    assert!(
        GuestManager::connect(
            Role::Service,
            &pins(),
            backing(),
            Witness(Case::Valid, 0),
            0
        )
        .is_err()
    );
    let (client, mut server) = pair();
    let worker = thread::spawn(move || {
        external(&mut server);
        server.write_all(b"ERROR refused\r\n").unwrap();
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
    });
    assert!(Bus::authenticate(client, deadline()).is_err());
    worker.join().unwrap();
    let (client, _silent) = pair();
    let until = Monotonic.now().unwrap() + 20_000_000;
    assert!(Bus::authenticate(client, until).is_err());
    assert!(Monotonic.now().unwrap() >= until);
}

#[test]
fn pinned_owner_must_be_pid_one() {
    for pid in [1, 2] {
        let (client, mut server) = pair();
        let worker = thread::spawn(move || {
            identify(&mut server, pid);
            assert_eq!(server.read(&mut [0]).unwrap(), 0);
        });
        let until = deadline();
        let bus = Bus::authenticate(client, until).unwrap();
        let result = GuestManager::start(enrolled(), bus, Witness(Case::Valid, 0), until);
        assert_eq!(result.is_ok(), pid == 1);
        drop(result);
        worker.join().unwrap();
    }
}

#[test]
fn unsolicited_rights_fail_and_close_even_during_auth() {
    let (client, server) = pair();
    let (reader, writer) = UnixStream::pair().unwrap();
    reader.set_nonblocking(true).unwrap();
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut controls = SendAncillaryBuffer::new(&mut space);
    let rights = [writer.as_fd()];
    assert!(controls.push(SendAncillaryMessage::ScmRights(&rights)));
    assert_eq!(
        net::sendmsg(
            &server,
            &[IoSlice::new(b"O")],
            &mut controls,
            SendFlags::NOSIGNAL
        )
        .unwrap(),
        1
    );
    drop(writer);
    assert!(Bus::authenticate(client, deadline()).is_err());
    // EOF, not EAGAIN, proves the received writer wasn't left installed.
    assert_eq!(rustix::io::read(&reader, &mut [0]).unwrap(), 0);
}
