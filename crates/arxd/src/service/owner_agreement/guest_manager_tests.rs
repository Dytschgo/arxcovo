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
        if method == "Get" {
            assert!(has("/org/freedesktop/systemd1/unit/arx_2dlookup_2eservice"));
        }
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
    let mut welcome = vec![0; 16];
    welcome[..4].copy_from_slice(&[b'l', 2, 1, 1]);
    number_field(&mut welcome, 5, 1);
    text_field(&mut welcome, 6, CLIENT);
    text_field(&mut welcome, 7, DRIVER);
    text_field(&mut welcome, 8, "s");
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
    let mut queued = finish(welcome, 2, &body);
    queued.extend(finish(acquired, 3, &body));
    server.write_all(&queued).unwrap();
}

fn owner(server: &mut UnixStream, serial: u32, value: &str) {
    let body = request(server, serial, "GetNameOwner", None);
    assert_eq!(wire::single_string(&body).unwrap(), SYSTEMD);
    name(server, serial, value);
}

fn identify(server: &mut UnixStream, pid: u32) {
    driver_identity(server, pid, 0, OWNER);
}

fn driver_identity(server: &mut UnixStream, pid: u32, uid: u32, final_owner: &str) {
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
    reply(server, 5, DRIVER, "u", &uid.to_le_bytes());
    if uid == 0 {
        owner(server, 6, final_owner);
    }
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

fn pidfd_reply(server: &mut UnixStream, serial: u32, pidfs: FileId, invocation: Id) {
    assert_eq!(
        request(server, serial, "GetUnitByPIDFD", Some(pidfs)),
        [0; 4]
    );
    let mut body = Vec::new();
    string(
        &mut body,
        "/org/freedesktop/systemd1/unit/arx_2dlookup_2eservice",
    );
    string(&mut body, "arx-lookup.service");
    body.resize(body.len().next_multiple_of(4), 0);
    body.extend(16u32.to_le_bytes());
    body.extend(invocation);
    reply(server, serial, OWNER, "osay", &body);
}

fn properties(
    server: &mut UnixStream,
    mut serial: u32,
    main: Credentials,
    wrong: Option<&str>,
) -> u32 {
    let text = |value: &str| {
        let mut out = vec![1, b's', 0];
        string(&mut out, value);
        out
    };
    let number = |n: u32| [b"\x01u\0\0".as_slice(), &n.to_le_bytes()].concat();
    let boolean = |b: bool| vec![1, b'b', 0, 0, u8::from(b), 0, 0, 0];
    let mut dropin = Vec::new();
    string(
        &mut dropin,
        "/etc/systemd/system/arx-lookup.service.d/10-paired.conf",
    );
    let mut paths = b"\x02as\0".to_vec();
    paths.extend((dropin.len() as u32).to_le_bytes());
    paths.extend(dropin);
    let mut invocation = b"\x02ay\0\x10\0\0\0".to_vec();
    invocation.extend([5; 16]);
    let expected = vec![
        (UNIT, "LoadState", text("loaded")),
        (UNIT, "ActiveState", text("active")),
        (UNIT, "SubState", text("running")),
        (SERVICE, "Type", text("exec")),
        (SERVICE, "MainPID", number(main.pid)),
        (SERVICE, "UID", number(main.uid)),
        (SERVICE, "GID", number(main.gid)),
        (UNIT, "Id", text("arx-lookup.service")),
        (UNIT, "InvocationID", invocation),
        (
            UNIT,
            "FragmentPath",
            text("/etc/systemd/system/arx-lookup.service"),
        ),
        (UNIT, "DropInPaths", paths),
        (SERVICE, "NoNewPrivileges", boolean(true)),
        (SERVICE, "Restart", text("no")),
        (SERVICE, "NRestarts", number(0)),
        // ADR 0101 option 1: the static identity is pinned by name too.
        (SERVICE, "DynamicUser", boolean(false)),
        (SERVICE, "User", text("arx-lookup")),
    ];
    for (interface, key, mut value) in expected {
        let mut body = Vec::new();
        string(&mut body, interface);
        string(&mut body, key);
        assert_eq!(request(server, serial, "Get", None), body);
        if wrong == Some(key) {
            match key {
                "DropInPaths" => {
                    string(&mut value, "/etc/extra.conf");
                    let len = (value.len() - 8) as u32;
                    value[4..8].copy_from_slice(&len.to_le_bytes());
                }
                "InvocationID" => value[8] ^= 1,
                _ if value[1] == b's' => value = text("other"),
                _ => value[4] ^= 1,
            }
        }
        reply(server, serial, OWNER, "v", &value);
        serial += 1;
        if wrong == Some(key) {
            break;
        }
    }
    serial
}

fn observe(server: &mut UnixStream, case: Case, task: super::super::Task) {
    owner(server, 7, OWNER);
    pidfd_reply(server, 8, task.pidfs, [5; 16]);
    let wrong = match case {
        Case::Unloaded => Some("LoadState"),
        Case::Sibling => Some("MainPID"),
        Case::RecycledUid => Some("UID"),
        _ => None,
    };
    let main = Credentials {
        pid: task.pid,
        uid: task.uids[0],
        gid: task.gids[0],
    };
    let serial = properties(server, 9, main, wrong);
    if wrong.is_some() {
        return;
    }
    let changed = case == Case::Restart;
    pidfd_reply(
        server,
        serial,
        task.pidfs,
        [if changed { 6 } else { 5 }; 16],
    );
    if !changed {
        owner(
            server,
            serial + 1,
            if case == Case::NewOwner {
                ":1.8"
            } else {
                OWNER
            },
        );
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

fn guest_pins() -> Pins<'static> {
    let mut guest = pins();
    guest.candidate.id = "arx-candidate.service".into();
    guest.candidate.object = "/org/freedesktop/systemd1/unit/arx_2dcandidate_2eservice".into();
    guest.service.id = "arx-lookup.service".into();
    guest.service.object = "/org/freedesktop/systemd1/unit/arx_2dlookup_2eservice".into();
    guest
}

fn enrolled() -> Enrollment {
    let mut e = Enrollment::peer(Role::Candidate, &guest_pins(), backing()).unwrap();
    // The private socket pair belongs to the ordinary test login. Exercise
    // the actual pidfd without needing the guest's static lookup account.
    e.profile.fixed = (geteuid().as_raw(), getegid().as_raw());
    e
}

#[test]
fn only_canonical_services_and_matching_live_ids_can_enroll() {
    use super::super::Task;
    let task = |uid| Task {
        pidfs: FileId { dev: 1, ino: 2 },
        pid: 42,
        tgid: 42,
        uids: [uid; 4],
        gids: [uid; 4],
        exited: false,
    };
    for (unit, uid) in [
        ("arx-candidate.service", 980),
        ("arx-observer.service", 981),
        ("arx-lookup.service", 982),
    ] {
        let profile = enroll::Profile::named(unit).unwrap();
        assert!(profile.credentials(task(uid)).is_ok());
        assert!(profile.credentials(task(uid - 1)).is_err());
        let mut mixed = task(uid);
        mixed.uids[3] += 1;
        assert!(profile.credentials(mixed).is_err());
        mixed = task(uid);
        mixed.gids = [uid + 1; 4];
        assert!(profile.credentials(mixed).is_err());
        mixed = task(uid);
        mixed.tgid += 1;
        assert!(profile.credentials(mixed).is_err());
    }
    // ADR 0101 option 1: only the exact static lookup pair. Never a dynamic
    // allocation, another proof identity, root or a mismatched pair.
    assert_eq!(enroll::LOOKUP.fixed, (982, 982));
    assert!(enroll::LOOKUP.credentials(task(982)).is_ok());
    for uid in [0, 1, 980, 981, 983, 1061, 61184, 62000, 65519, 65534] {
        assert!(enroll::LOOKUP.credentials(task(uid)).is_err(), "{uid}");
    }
    for (uid, gid) in [(982, 0), (982, 980), (982, 61184), (61184, 982), (0, 982)] {
        let mut mismatched = task(uid);
        mismatched.gids = [gid; 4];
        assert!(
            enroll::LOOKUP.credentials(mismatched).is_err(),
            "{uid}:{gid}"
        );
    }
    assert!(enroll::Profile::named("arx-lookup@1.service").is_err());
    let mut p = guest_pins();
    assert!(Enrollment::peer(Role::Service, &p, backing()).is_ok());
    p.candidate.object.push_str("_alias");
    assert!(Enrollment::peer(Role::Candidate, &p, backing()).is_err());
    assert!(Enrollment::peer(Role::Service, &p, backing()).is_err());
}

#[test]
fn each_static_lookup_unit_property_is_required_even_with_a_valid_invocation() {
    let main = Credentials {
        pid: 42,
        uid: 982,
        gid: 982,
    };
    let keys = [
        "LoadState",
        "ActiveState",
        "SubState",
        "Type",
        "MainPID",
        "UID",
        "GID",
        "Id",
        "InvocationID",
        "FragmentPath",
        "DropInPaths",
        "NoNewPrivileges",
        "Restart",
        "NRestarts",
        "DynamicUser",
        "User",
    ];
    for wrong in std::iter::once(None).chain(keys.into_iter().map(Some)) {
        let (client, mut server) = pair();
        let worker = thread::spawn(move || {
            identify(&mut server, 1);
            properties(&mut server, 7, main, wrong);
            assert_eq!(server.read(&mut [0]).unwrap(), 0);
        });
        let until = deadline();
        let mut bus = Bus::authenticate(client, until).unwrap();
        assert_eq!(
            bus.identity(until).unwrap(),
            (pins().bus_id, OWNER.to_owned())
        );
        let result = enroll::LOOKUP.state(&mut bus, OWNER, main, [5; 16], until);
        assert_eq!(result.is_ok(), wrong.is_none(), "{wrong:?}");
        drop(bus);
        worker.join().unwrap();
    }
}

// This test process's own pidfs handle, or None where the kernel or the
// credentials cannot provide one. Each unsupported path is refused first.
fn live_original() -> Option<(Pidfd, super::super::Task, (OwnedFd, UnixStream))> {
    if geteuid().is_root() || getegid().is_root() {
        eprintln!("Manager peer contract needs ordinary credentials");
        return None;
    }
    let (socket, remote) = pair();
    let fd = match uapi::peer_pidfd(&socket) {
        Ok(fd) => fd,
        Err(Errno::NOPROTOOPT | Errno::OPNOTSUPP | Errno::NOSYS) => {
            assert!(Pidfd::from_peer(&socket, deadline()).is_err());
            eprintln!("Manager peer contract refused without SO_PEERPIDFD");
            return None;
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
        return None;
    }
    let task = original.live(deadline()).unwrap();
    Some((original, task, (socket, remote)))
}

#[test]
fn original_handle_and_live_state_are_both_required() {
    let Some((original, task, _sockets)) = live_original() else {
        return;
    };
    assert!(super::identify(&original, "lookup.service", deadline()).is_err());
    for drift in [false, true] {
        let (client, mut server) = pair();
        let worker = thread::spawn(move || {
            identify(&mut server, 1);
            let main = Credentials {
                pid: task.pid,
                uid: task.uids[0],
                gid: task.gids[0],
            };
            let mut serial = 7;
            pidfd_reply(&mut server, serial, task.pidfs, [5; 16]);
            for pass in 0..2 {
                let wrong = (drift && pass == 1).then_some("InvocationID");
                serial = properties(&mut server, serial + 1, main, wrong);
                if wrong.is_some() {
                    break;
                }
                pidfd_reply(&mut server, serial, task.pidfs, [5; 16]);
                serial += 1;
                owner(&mut server, serial, OWNER);
            }
            assert_eq!(server.read(&mut [0]).unwrap(), 0);
        });
        let until = deadline();
        let bus = Bus::authenticate(client, until).unwrap();
        let result = enroll::identify_on(&original, enrolled().profile, bus, until);
        assert_eq!(result.ok(), (!drift).then_some([5; 16]));
        worker.join().unwrap();
    }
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
                    && seen.unit == guest_pins().service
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
    let (result, status) = trace::capture(|| discover(0));
    assert!(result.is_err());
    assert_eq!(status, Some(128));
    assert!(
        GuestManager::connect(
            Role::Service,
            &guest_pins(),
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
    let (result, status) = trace::capture(|| Bus::authenticate(client, deadline()));
    assert!(result.is_err());
    assert_eq!(status, Some(156)); // EXTERNAL accepted, FD negotiation failed
    worker.join().unwrap();
    let (client, _silent) = pair();
    let until = Monotonic.now().unwrap() + 20_000_000;
    assert!(Bus::authenticate(client, until).is_err());
    assert!(Monotonic.now().unwrap() >= until);
}

#[test]
fn malformed_hello_after_successful_auth_is_a_reply_refusal() {
    let (client, mut server) = pair();
    let worker = thread::spawn(move || {
        external(&mut server);
        server.write_all(b"AGREE_UNIX_FD\r\n").unwrap();
        expect(&mut server, b"BEGIN\r\n");
        assert!(request(&mut server, 1, "Hello", None).is_empty());
        server.write_all(&[0; 16]).unwrap();
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
    });
    let (result, status) = trace::capture(|| Bus::authenticate(client, deadline()));
    assert!(result.is_err());
    assert_eq!(status, Some(164));
    worker.join().unwrap();
}

#[test]
fn discovery_reports_verification_separately_from_the_driver_request() {
    for (pid, uid, last, expected) in [
        (2, 0, OWNER, Some(184)),
        (1, 980, OWNER, Some(192)),
        (1, 0, ":1.4", Some(196)),
        (1, 0, OWNER, None),
    ] {
        let (client, mut server) = pair();
        let worker = thread::spawn(move || {
            driver_identity(&mut server, pid, uid, last);
            assert_eq!(server.read(&mut [0]).unwrap(), 0);
        });
        let until = deadline();
        let (result, status) = trace::capture(|| Bus::authenticate(client, until)?.identity(until));
        assert_eq!(result.is_ok(), expected.is_none());
        assert_eq!(status, expected);
        worker.join().unwrap();
    }
}

#[test]
fn pinned_owner_must_be_pid_one() {
    for (pid, uid, last, different_bus) in [
        (1, 0, OWNER, false),
        (2, 0, OWNER, false),
        (1, 980, OWNER, false),
        (1, 0, ":1.4", false),
        (1, 0, OWNER, true),
    ] {
        let (client, mut server) = pair();
        let worker = thread::spawn(move || {
            driver_identity(&mut server, pid, uid, last);
            assert_eq!(server.read(&mut [0]).unwrap(), 0);
        });
        let until = deadline();
        let bus = Bus::authenticate(client, until).unwrap();
        let mut expected = enrolled();
        expected.bus_id[0] ^= u8::from(different_bus);
        let result = GuestManager::start(expected, bus, Witness(Case::Valid, 0), until);
        assert_eq!(
            result.is_ok(),
            pid == 1 && uid == 0 && last == OWNER && !different_bus
        );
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
    let (result, status) = trace::capture(|| Bus::authenticate(client, deadline()));
    assert!(result.is_err());
    assert_eq!(status, Some(152)); // EXTERNAL sent but no accepted reply
    // EOF, not EAGAIN, proves the received writer wasn't left installed.
    assert_eq!(rustix::io::read(&reader, &mut [0]).unwrap(), 0);
}

// Where one persistent identity round departs from the valid exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    None,
    LeadingOwner,
    Property(usize, &'static str),
    Handle(usize),
    TrailingOwner(usize),
}

// One full identity on an already authenticated stream: owner, original
// pidfd lookup, then two complete property samples each closed by the same
// lookup and owner. Returns the next serial. Never a Hello or GetId.
fn session_round(
    server: &mut UnixStream,
    mut serial: u32,
    task: super::super::Task,
    fault: Fault,
) -> u32 {
    let main = Credentials {
        pid: task.pid,
        uid: task.uids[0],
        gid: task.gids[0],
    };
    let leading = fault == Fault::LeadingOwner;
    owner(server, serial, if leading { ":1.8" } else { OWNER });
    serial += 1;
    if leading {
        return serial;
    }
    pidfd_reply(server, serial, task.pidfs, [5; 16]);
    serial += 1;
    for pass in 0..2 {
        let wrong = match fault {
            Fault::Property(p, key) if p == pass => Some(key),
            _ => None,
        };
        serial = properties(server, serial, main, wrong);
        if wrong.is_some() {
            return serial;
        }
        let restarted = fault == Fault::Handle(pass);
        pidfd_reply(
            server,
            serial,
            task.pidfs,
            [if restarted { 6 } else { 5 }; 16],
        );
        serial += 1;
        if restarted {
            return serial;
        }
        let moved = fault == Fault::TrailingOwner(pass);
        owner(server, serial, if moved { ":1.8" } else { OWNER });
        serial += 1;
        if moved {
            return serial;
        }
    }
    serial
}

fn open_session(client: OwnedFd, until: Ns) -> Session {
    let bus = Bus::authenticate(client, until).unwrap();
    let session = Session::from_bus(bus, Some((pins().bus_id, OWNER)), until).unwrap();
    assert_eq!(session.identity(), (pins().bus_id, OWNER));
    session
}

#[test]
fn session_reuses_one_bus_and_repeats_every_identity_check() {
    let Some((original, task, _sockets)) = live_original() else {
        return;
    };
    let profile = enrolled().profile;
    let (client, mut server) = pair();
    let worker = thread::spawn(move || {
        // A single SASL exchange, Hello and driver identity for the stream.
        identify(&mut server, 1);
        let mut serial = 7;
        for _ in 0..3 {
            let next = session_round(&mut server, serial, task, Fault::None);
            // GetNameOwner, GetUnitByPIDFD, 2 x (16 Get, lookup, owner).
            assert_eq!(next - serial, 2 + 2 * (16 + 2));
            serial = next;
        }
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
    });
    let until = deadline();
    let mut session = open_session(client, until);
    for _ in 0..3 {
        assert_eq!(
            session.identify_profile(&original, profile, until).unwrap(),
            [5; 16]
        );
        assert!(!session.closed());
    }
    drop(session);
    worker.join().unwrap();
}

#[test]
fn session_caches_nothing_across_identities_and_closes_on_any_refusal() {
    let Some((original, task, _sockets)) = live_original() else {
        return;
    };
    let profile = enrolled().profile;
    let mut faults = vec![
        Fault::LeadingOwner,
        Fault::Handle(0),
        Fault::Handle(1),
        Fault::TrailingOwner(0),
        Fault::TrailingOwner(1),
    ];
    for pass in 0..2 {
        for key in ["LoadState", "MainPID", "InvocationID", "User", "NRestarts"] {
            faults.push(Fault::Property(pass, key));
        }
    }
    for fault in faults {
        let (client, mut server) = pair();
        let worker = thread::spawn(move || {
            identify(&mut server, 1);
            let serial = session_round(&mut server, 7, task, Fault::None);
            session_round(&mut server, serial, task, fault);
            // The refusal closes the stream. Nothing follows the fault,
            // including on the later call that must fail closed.
            assert_eq!(server.read(&mut [0]).unwrap(), 0, "{fault:?}");
        });
        let until = deadline();
        let mut session = open_session(client, until);
        assert_eq!(
            session.identify_profile(&original, profile, until).unwrap(),
            [5; 16],
            "{fault:?}"
        );
        assert!(
            session.identify_profile(&original, profile, until).is_err(),
            "{fault:?}"
        );
        assert!(session.closed(), "{fault:?}");
        for _ in 0..2 {
            assert!(session.identify_profile(&original, profile, until).is_err());
            assert!(
                session
                    .identify(&original, "arx-lookup.service", until)
                    .is_err()
            );
        }
        worker.join().unwrap();
        assert!(session.closed());
    }
}

#[test]
fn session_refuses_unsolicited_traffic_and_unknown_units_without_sending() {
    let Some((original, task, _sockets)) = live_original() else {
        return;
    };
    let profile = enrolled().profile;
    let (client, mut server) = pair();
    let (done, finished) = std::sync::mpsc::channel();
    let (sent, stray) = std::sync::mpsc::channel();
    let worker = thread::spawn(move || {
        identify(&mut server, 1);
        session_round(&mut server, 7, task, Fault::None);
        // A stray frame between identities. The next call must refuse at
        // its quiet check before writing its own GetNameOwner request.
        finished.recv().unwrap();
        server.write_all(b"l").unwrap();
        sent.send(()).unwrap();
        match server.read(&mut [0]) {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("unexpected peer traffic after stray byte: {other:?}"),
        }
    });
    let until = deadline();
    let mut session = open_session(client, until);
    assert_eq!(
        session.identify_profile(&original, profile, until).unwrap(),
        [5; 16]
    );
    done.send(()).unwrap();
    stray.recv().unwrap();
    assert!(session.identify_profile(&original, profile, until).is_err());
    assert!(session.closed());
    worker.join().unwrap();

    // A refused unit name also discards the session before any bus traffic.
    let (client, mut server) = pair();
    let worker = thread::spawn(move || {
        identify(&mut server, 1);
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
    });
    let mut session = open_session(client, until);
    assert!(
        session
            .identify(&original, "lookup.service", until)
            .is_err()
    );
    assert!(session.closed());
    assert!(session.identify_profile(&original, profile, until).is_err());
    worker.join().unwrap();
}

#[test]
fn session_requires_the_pinned_bus_and_systemd_owner() {
    assert!(Session::open(0).is_err());
    assert!(Session::connect(pins().bus_id, OWNER, 0).is_err());
    let mut other = pins().bus_id;
    other[0] ^= 1;
    for (expected, pid, accepted) in [
        (Some((pins().bus_id, OWNER)), 1, true),
        (None, 1, true),
        (Some((other, OWNER)), 1, false),
        (Some((pins().bus_id, ":1.9")), 1, false),
        (None, 2, false),
    ] {
        let (client, mut server) = pair();
        let worker = thread::spawn(move || {
            identify(&mut server, pid);
            assert_eq!(server.read(&mut [0]).unwrap(), 0);
        });
        let until = deadline();
        let bus = Bus::authenticate(client, until).unwrap();
        let result = Session::from_bus(bus, expected, until);
        assert_eq!(result.is_ok(), accepted, "{expected:?} {pid}");
        if let Ok(session) = result {
            assert_eq!(session.identity(), (pins().bus_id, OWNER));
            assert!(!session.closed());
        }
        worker.join().unwrap();
    }
}
