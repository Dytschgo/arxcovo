//! Real Unix sockets and pidfds. Only the root IDs, unit observations and
//! provisioning records are fixtures. The two listeners live in separate processes.
#![forbid(unsafe_code)]

use super::super::{Activation, sealed_bytes};
use super::*;
use crate::service::{
    launch::eligibility::EligibilitySource, linux_test_installed::launch::observer,
};
use crate::vm::linux_storage::native::provisioning::mounts::legacy_mount;
use rustix::{
    fs::{MemfdFlags, SealFlags},
    io::{FdFlags, fcntl_getfd},
    net::{AddressFamily, SocketFlags, SocketType, socketpair},
    process::{getgid, getuid},
};
use std::{
    io::Write,
    os::{
        fd::AsRawFd,
        unix::fs::{PermissionsExt, symlink},
    },
    path::Path,
    process::{Child, Command, Stdio},
};

const INVOCATION: Id = [7; 16];
const IMAGE: Image = Image {
    identity: (1, 2),
    changed: 101,
    digest: [4; 32],
    stamp: (1, 2, 0, 0, 1),
};
const MODE: &str = "ARX_SEQPACKET_FIXTURE";
const BOTH: [Endpoint; 2] = [Endpoint::P0, Endpoint::Writer];

fn by() -> Instant {
    Instant::now() + Duration::from_secs(5)
}
fn owner() -> (u32, u32) {
    (getuid().as_raw(), getgid().as_raw())
}

fn facts(unit: Unit, main: u32) -> Facts {
    Facts {
        unit,
        main,
        invocation: INVOCATION,
        reload: false,
        status: format!("generation={}", hex::encode(IMAGE.digest)),
        started: 103,
        capabilities: 16,
    }
}

fn pair() -> Result<(OwnedFd, OwnedFd)> {
    let (a, b) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    for socket in [&a, &b] {
        sockopt::set_socket_passcred(socket, true)?;
    }
    Ok((a, b))
}

fn sealed(bytes: &[u8]) -> Result<OwnedFd> {
    let mut file = File::from(fs::memfd_create(
        "role",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    file.write_all(bytes)?;
    fs::fcntl_add_seals(
        &file,
        SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL,
    )?;
    Ok(File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?.into())
}

fn roles(runtime: bool) -> Result<Vec<OwnedFd>> {
    let mut fds = Vec::new();
    for i in 0..10 + usize::from(runtime) {
        // The loop device is a stand-in. Actual volume qualification needs hardware.
        fds.push(
            File::open(match i {
                4 | 5 => "/proc/self/exe",
                7 => "/dev/null",
                _ => "/",
            })?
            .into(),
        );
    }
    let mut profile = super::super::super::pair::tests::setup().profile;
    profile.invocation = INVOCATION;
    let pins = crate::vm::linux_storage::native::installed::test_custody_pins(
        "/work".into(),
        "/outer".into(),
    );
    fds.push(super::super::Bound::seal(
        &profile,
        &pins,
        vec!["/system.slice/arxd.service".into()],
    )?);
    Ok(fds)
}

fn root() -> Result<tempfile::TempDir> {
    let temp = tempfile::tempdir()?;
    mode(temp.path(), 0o700)?;
    std::fs::create_dir(temp.path().join("run"))?;
    mode(&temp.path().join("run"), 0o755)?;
    Ok(temp)
}

fn mode(path: &Path, value: u32) -> Result<()> {
    Ok(std::fs::set_permissions(
        path,
        std::fs::Permissions::from_mode(value),
    )?)
}

#[test]
fn pinned_paths_refuse_symlinks_modes_links_replacement_and_dead_listeners() -> Result<()> {
    for endpoint in BOTH {
        let temp = root()?;
        let base = temp.path();
        let tree = path::Tree::fixture(base)?;
        let connect = || tree.connect(endpoint, by());
        assert!(connect().is_err());
        let listener = path::Tree::fixture(base)?.listen(endpoint)?;
        let installed = base.join("run/arxcovo/installed");
        let dir = installed.join(endpoint.directory());
        let socket = dir.join("manager.sock");
        assert!(path::Tree::fixture(base)?.listen(endpoint).is_err());
        for (name, normal, wrong) in [
            (&socket, 0o600, 0o660),
            (&dir, 0o700, 0o750),
            (&installed, 0o755, 0o775),
        ] {
            mode(name, wrong)?;
            assert!(connect().is_err());
            mode(name, normal)?;
        }
        for name in [
            base.join("run"),
            base.join("run/arxcovo"),
            installed.clone(),
            dir.clone(),
            socket.clone(),
        ] {
            let moved = name.with_extension("moved");
            std::fs::rename(&name, &moved)?;
            symlink(&moved, &name)?;
            assert!(connect().is_err());
            std::fs::remove_file(&name)?;
            std::fs::rename(moved, name)?;
        }
        let alias = dir.join("alias");
        std::fs::hard_link(&socket, &alias)?;
        assert!(connect().is_err());
        std::fs::remove_file(&alias)?;
        let connected = connect()?;
        assert!(fcntl_getfd(&connected)?.contains(FdFlags::CLOEXEC));
        assert!(fs::fcntl_getfl(&connected)?.contains(OFlags::NONBLOCK));
        let accepted = listener.accept()?;
        assert!(super::connected(&accepted, owner()).is_err());
        assert!(tree.connect(endpoint, Instant::now()).is_err());
        std::fs::rename(&socket, &alias)?;
        std::fs::write(&socket, b"foreign")?;
        assert!(connect().is_err());
        drop(listener);
        assert_eq!(std::fs::read(&socket)?, b"foreign");
        std::fs::remove_file(&socket)?;
        std::fs::rename(alias, &socket)?;
        assert!(connect().is_err());
        let replacement = path::Tree::fixture(base)?.listen(endpoint)?;
        drop(replacement);
        assert!(!socket.exists());
        let _stream = std::os::unix::net::UnixListener::bind(&socket)?;
        mode(&socket, 0o600)?;
        assert!(connect().is_err());
    }
    Ok(())
}

#[test]
fn acl_on_private_directory_refuses_even_with_exact_mode() -> Result<()> {
    let mut acl = 2_u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (1_u16, 7_u16, u32::MAX),
        (2, 0, 4242),
        (4, 0, u32::MAX),
        (16, 0, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(perm.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    for endpoint in BOTH {
        let temp = root()?;
        let base = temp.path();
        let _listener = path::Tree::fixture(base)?.listen(endpoint)?;
        let dir = File::open(
            base.join("run/arxcovo/installed")
                .join(endpoint.directory()),
        )?;
        for name in [c"system.posix_acl_default", c"system.posix_acl_access"] {
            fs::fsetxattr(&dir, name, &acl, fs::XattrFlags::empty())?;
            assert_eq!(fs::fstat(&dir)?.st_mode & 0o7777, 0o700);
            assert!(path::Tree::fixture(base)?.connect(endpoint, by()).is_err());
            fs::fremovexattr(&dir, name)?;
        }
    }
    Ok(())
}

#[test]
fn full_backlog_and_silent_peer_are_bounded() -> Result<()> {
    let temp = root()?;
    let endpoint = Endpoint::P0;
    let listener = path::Tree::fixture(temp.path())?.listen(endpoint)?;
    let tree = path::Tree::fixture(temp.path())?;
    let _one = tree.connect(endpoint, by())?;
    let _two = tree.connect(endpoint, by())?;
    assert!(tree.connect(endpoint, by()).is_err());
    let socket = listener.accept()?;
    let peer = LivePeer::pin(sockopt::socket_peercred(&socket)?)?;
    let deadline = Instant::now() + Duration::from_millis(20);
    assert!(manager::receive::<Request, 0>(&socket, &peer, deadline).is_err());
    assert!(Instant::now() >= deadline);
    Ok(())
}

fn fixture_command(mode: &str) -> Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("--exact")
        .arg(format!(
            "{}::manager_process",
            module_path!().split_once("::").unwrap().1
        ))
        .env(MODE, mode)
        .env("ARX_FIXTURE_MAIN", std::process::id().to_string());
    Ok(command)
}

#[test]
fn a_forwarded_endpoint_cannot_change_the_packet_sender() -> Result<()> {
    let (socket, server) = pair()?;
    assert!(manager::ManagerPort::new(socket.try_clone()?, INVOCATION).is_err());
    let peer = LivePeer::pin(sockopt::socket_peercred(&server)?)?;
    let status = fixture_command("forward")?
        .stdin(Stdio::from(socket.try_clone()?))
        .status()?;
    assert!(status.success());
    assert!(manager::receive::<Request, 0>(&server, &peer, by()).is_err());
    // The same well-formed message from the actual connector does qualify.
    send_storage(&socket)?;
    manager::receive::<Request, 0>(&server, &peer, by())?;
    Ok(())
}

fn send_storage(socket: &impl AsFd) -> Result<()> {
    manager::send_record(
        socket,
        &Request {
            version: 1,
            invocation: INVOCATION,
            role: Role::Storage,
            challenge: [3; 16],
        },
        &[],
        by(),
    )
}

#[test]
fn storage_rejects_the_legacy_socket_count_and_the_runtime_alias() -> Result<()> {
    for (runtime, legacy_runtime) in [(false, false), (true, true), (true, false)] {
        let (socket, server) = pair()?;
        let peer = LivePeer::pin(sockopt::socket_peercred(&socket)?)?;
        let activation = Activation {
            socket,
            peer,
            invocation: INVOCATION,
        };
        std::thread::scope(|scope| -> Result<()> {
            let sender = scope.spawn(move || -> Result<()> {
                let peer = LivePeer::pin(sockopt::socket_peercred(&server)?)?;
                let (request, []): (Request, _) = manager::receive(&server, &peer, by())?;
                let mut fds = roles(legacy_runtime)?;
                let (forwarded, _held) = pair()?;
                fds.insert(fds.len() - 1, forwarded);
                manager::send_record(
                    &server,
                    &request,
                    &fds.iter().map(AsFd::as_fd).collect::<Vec<_>>(),
                    by(),
                )
            });
            assert!(activation.storage(runtime, by()).is_err());
            sender.join().unwrap()
        })?;
    }
    assert!(sealed_bytes(&File::open("/dev/null")?.into(), 16_384).is_err());
    Ok(())
}

fn check_client(client: &Client, expected: &Facts) -> Result<()> {
    client.authenticate(expected, &IMAGE, IMAGE.identity, IMAGE.digest)?;
    for bad in [
        Facts {
            main: expected.main + 1,
            ..expected.clone()
        },
        Facts {
            unit: Unit::Manager(Endpoint::Writer),
            ..expected.clone()
        },
        Facts {
            invocation: [1; 16],
            ..expected.clone()
        },
        Facts {
            reload: true,
            ..expected.clone()
        },
    ] {
        assert!(
            client
                .authenticate(&bad, &IMAGE, IMAGE.identity, IMAGE.digest)
                .is_err()
        );
    }
    assert!(client.validate(expected, [9; 16]).is_err());
    assert!(
        client
            .authenticate(expected, &IMAGE, (1, 3), IMAGE.digest)
            .is_err()
    );
    assert!(
        client
            .authenticate(expected, &IMAGE, IMAGE.identity, [8; 32])
            .is_err()
    );
    Ok(())
}

fn check_generation(connection: &Connection, main: u32) -> Result<()> {
    let good = facts(Unit::Manager(connection.endpoint), main);
    let pin = Some((IMAGE.digest, good.capabilities));
    connection.confirm(&good, &IMAGE, 102, pin)?;
    for bad in [
        Facts {
            main: main + 1,
            ..good.clone()
        },
        Facts {
            unit: Unit::Supervisor,
            ..good.clone()
        },
        Facts {
            invocation: [9; 16],
            ..good.clone()
        },
        Facts {
            reload: true,
            ..good.clone()
        },
        Facts {
            status: String::new(),
            ..good.clone()
        },
        Facts {
            status: format!("generation={}", hex::encode([3; 32])),
            ..good.clone()
        },
        Facts {
            started: 101,
            ..good.clone()
        },
        Facts {
            started: 102,
            ..good.clone()
        },
        Facts {
            capabilities: 17,
            ..good.clone()
        },
    ] {
        assert!(connection.confirm(&bad, &IMAGE, 102, pin).is_err());
    }
    assert!(
        connection
            .confirm(&good, &IMAGE, 102, Some(([5; 32], 16)))
            .is_err()
    );
    assert!(
        connection
            .confirm(
                &good,
                &Image {
                    changed: 104,
                    ..IMAGE
                },
                102,
                pin
            )
            .is_err()
    );
    Ok(())
}

fn serve_writer(client: &Client) -> Result<()> {
    let (record, mut fds): (observer::Record, _) =
        manager::receive_record(&client.socket, &client.peer, 1, by())?;
    let reader = record.receive(&mut fds, 0)?.ok_or(UNCONFIRMED)?;
    let binding = reader.binding().ok_or(UNCONFIRMED)?;
    assert_eq!(binding.main_start, client.start);
    assert_eq!(
        reader.main(),
        client
            .peer
            .credentials
            .pid
            .as_raw_nonzero()
            .get()
            .cast_unsigned()
    );
    client.check(binding.invocation, by())?;
    let (request, []): (manager::Control<manager::Request>, _) =
        manager::receive(&client.socket, &client.peer, by())?;
    let manager::Request::ClaimScope {
        supervisor,
        index: 0,
    } = request.message
    else {
        return Err(UNCONFIRMED.into());
    };
    client.check(supervisor, by())?;
    let scope = crate::vm::linux_storage::clone::writer::ClaimScope {
        id: [2; 16],
        gid: 12,
        anchor: [3; 16],
        baseline_objects: 1,
        baseline_bytes: 4096,
    };
    client.grant(
        &client.socket,
        &manager::Control {
            sequence: request.sequence,
            deadline: request.deadline,
            message: Some(manager::ScopeRecord::from(scope)),
        },
        &[],
        by(),
    )?;
    // Keep the peer alive through the client's post-receive pidfd check.
    wire::wait(&client.socket, PollFlags::IN, by())?;
    Ok(())
}

#[test]
fn manager_process() -> Result<()> {
    let Ok(mode) = std::env::var(MODE) else {
        return Ok(());
    };
    if mode == "forward" {
        return send_storage(&std::io::stdin());
    }
    ensure!(
        matches!(mode.as_str(), "storage" | "runtime" | "writer"),
        UNCONFIRMED
    );
    let main = std::env::var("ARX_FIXTURE_MAIN")?.parse()?;
    let root = std::env::var_os("ARX_FIXTURE_ROOT").ok_or(UNCONFIRMED)?;
    let base = Path::new(&root);
    let endpoint = if mode == "writer" {
        Endpoint::Writer
    } else {
        Endpoint::P0
    };
    let listener = path::Tree::fixture(base)?.listen(endpoint)?;
    std::fs::write(base.join(&mode), b"ready")?;
    wire::wait(&listener.fd, PollFlags::IN, by())?;
    let socket = listener.accept()?;
    let peer = connected(&socket, owner())?;
    let expected = facts(Unit::Supervisor, main);
    let client = Client {
        socket,
        start: ticks(&peer)?,
        peer,
        invocation: INVOCATION,
        refused: std::cell::Cell::new(false),
        injected: Some(expected.clone()),
    };
    check_client(&client, &expected)?;
    if endpoint == Endpoint::Writer {
        return serve_writer(&client);
    }
    client.serve_p0(|role, _, _| match role {
        Role::Storage => roles(mode == "runtime"),
        Role::Census => Ok(vec![super::super::census::fixture(main, INVOCATION)?]),
        Role::QuotaObserver => Err(UNCONFIRMED.into()),
    })
}

fn start(base: &Path, mode: &str) -> Result<Child> {
    let mut process = fixture_command(mode)?
        .env("ARX_FIXTURE_ROOT", base)
        .spawn()?;
    let until = by();
    while !base.join(mode).exists() {
        ensure!(
            Instant::now() < until && process.try_wait()?.is_none(),
            UNCONFIRMED
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(process)
}

fn direct(base: &Path, endpoint: Endpoint, child: &Child) -> Result<Connection> {
    let socket = path::Tree::fixture(base)?.connect(endpoint, by())?;
    let ids = owner();
    assert!(connected(&socket, (ids.0 ^ 1, ids.1)).is_err());
    assert!(connected(&socket, (ids.0, ids.1 ^ 1)).is_err());
    let peer = connected(&socket, ids)?;
    let connection = Connection {
        socket,
        start: ticks(&peer)?,
        peer,
        endpoint,
        invocation: INVOCATION,
        image: IMAGE,
    };
    check_generation(&connection, child.id())?;
    Ok(connection)
}

/// Replace the named file with a new inode, as an installer would.
fn replace(path: &Path) -> Result<()> {
    let next = path.with_extension("next");
    std::fs::write(&next, b"other")?;
    Ok(std::fs::rename(next, path)?)
}

/// Grow the named file in place: same inode, new length and ctime.
fn append(path: &Path) -> Result<()> {
    let mut file = std::fs::OpenOptions::new().append(true).open(path)?;
    Ok(file.write_all(b"!")?)
}

#[test]
fn image_hashing_stays_outside_the_connect_window_and_swaps_still_refuse() -> Result<()> {
    type Swap = Option<(usize, fn(&Path) -> Result<()>)>;
    let cases: [(&str, Swap); 5] = [
        ("unchanged", None),
        ("image replaced", Some((0, replace))),
        ("image grown in place", Some((0, append))),
        ("fragment replaced", Some((1, replace))),
        ("fragment grown in place", Some((1, append))),
    ];
    for (name, swap) in cases {
        let temp = tempfile::tempdir()?;
        let files = [temp.path().join("arxd"), temp.path().join("unit.service")];
        std::fs::write(&files[0], b"image")?;
        std::fs::write(&files[1], b"[Service]")?;
        let names = [files[0].to_str().unwrap(), files[1].to_str().unwrap()];
        let cutoff = by();
        let hashed = std::cell::Cell::new(None);
        let result = Connection::open_with(
            Endpoint::P0,
            None,
            cutoff,
            names,
            |path, limit| {
                // The digest runs under the caller's cutoff, never the window.
                assert_eq!(limit, cutoff);
                std::thread::sleep(Duration::from_millis(5));
                let image = Image {
                    stamp: stamp(path)?,
                    ..IMAGE
                };
                hashed.set(Some(Instant::now()));
                Ok(image)
            },
            |window| {
                // The full window starts only after both files were hashed.
                let last: Instant = hashed.get().expect("hashed before connect");
                assert!(window >= last + WINDOW && window <= Instant::now() + WINDOW);
                let (socket, _remote) = pair()?;
                let peer = LivePeer::pin(sockopt::socket_peercred(&socket)?)?;
                Ok((socket, peer))
            },
            |_, unit, _| {
                if let Some((index, change)) = swap {
                    change(&files[index])?;
                }
                Ok(facts(unit, std::process::id()))
            },
        );
        assert_eq!(result.is_ok(), swap.is_none(), "{name}");
    }
    // A caller's nearer cutoff still bounds the window.
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("arxd");
    std::fs::write(&path, b"image")?;
    let name = path.to_str().unwrap();
    let cutoff = Instant::now() + Duration::from_millis(200);
    let seen = std::cell::Cell::new(None);
    assert!(
        Connection::open_with(
            Endpoint::Writer,
            None,
            cutoff,
            [name, name],
            |path, _| Ok(Image {
                stamp: stamp(path)?,
                ..IMAGE
            }),
            |window| {
                seen.set(Some(window));
                Err(UNCONFIRMED.into())
            },
            |_, _, _| panic!("observed without a connection"),
        )
        .is_err()
    );
    assert_eq!(seen.get(), Some(cutoff));
    Ok(())
}

#[test]
fn distinct_managers_storage_census_and_direct_writer_claim() -> Result<()> {
    for runtime in [false, true] {
        let temp = root()?;
        let base = temp.path();
        let mut p0 = start(base, if runtime { "runtime" } else { "storage" })?;
        let mut writer = start(base, "writer")?;
        assert_ne!(p0.id(), writer.id());
        let p = direct(base, Endpoint::P0, &p0)?;
        let activation = Activation {
            socket: p.socket,
            peer: p.peer,
            invocation: INVOCATION,
        };
        let (fds, bound) = activation.storage(runtime, by())?;
        let mounts = activation.mount_source()?;
        assert_eq!(fds.len(), 10 + usize::from(runtime));
        let root = format!("{} ", legacy_mount(fds[0].as_fd()).unwrap());
        assert!(
            mounts
                .read()
                .unwrap()
                .split(|&b| b == b'\n')
                .any(|row| row.starts_with(root.as_bytes()))
        );
        let bound: super::super::Bound = serde_json::from_slice(&sealed_bytes(&bound, 16_384)?)?;
        assert_eq!(bound.bytes, 4096);
        assert_eq!(bound.census_roots, ["/system.slice/arxd.service"]);
        let w = direct(base, Endpoint::Writer, &writer)?;
        let (record, fd) = observer::fixture(INVOCATION)?;
        manager::send_record(&w.socket, &record, &[fd.as_fd()], by())?;
        let [census] = activation.request(Role::Census, by())?;
        let record: serde_json::Value = serde_json::from_slice(&sealed_bytes(&census, 64 * 1024)?)?;
        assert_eq!(record["processes"][0]["pid"], std::process::id());
        let handoff = manager::Handoff::default();
        handoff.remember(&w.socket, INVOCATION, w.peer)?;
        let port = handoff.take(w.socket, INVOCATION)?;
        let scope = port.claim_scope(0, by())?.ok_or(UNCONFIRMED)?;
        assert_eq!(scope.id, [2; 16]);
        drop(port);
        drop(activation);
        assert!(writer.wait()?.success());
        assert!(p0.wait()?.success());
        // The receiver still has a readable mount table. The source must
        // nevertheless refuse after P0 exits, including after PID reuse.
        assert!(mounts.read().is_err());
    }
    Ok(())
}

#[test]
fn wrong_root_main_never_reaches_provision_or_a_writer_grant() -> Result<()> {
    let make = || -> Result<(Client, OwnedFd)> {
        let (socket, remote) = pair()?;
        let peer = LivePeer::pin(sockopt::socket_peercred(&socket)?)?;
        let bad = facts(Unit::Supervisor, std::process::id() + 1);
        Ok((
            Client {
                socket,
                start: ticks(&peer)?,
                peer,
                invocation: INVOCATION,
                refused: std::cell::Cell::new(false),
                injected: Some(bad),
            },
            remote,
        ))
    };
    let (client, remote) = make()?;
    send_storage(&remote)?;
    assert!(
        client
            .serve_p0(|_, _, _| panic!("unverified client got storage"))
            .is_err()
    );
    let mut byte = [0; 1];
    assert_eq!(
        rustix::net::recv(&remote, &mut byte, rustix::net::RecvFlags::DONTWAIT)?.0,
        0
    );

    let (mut client, remote) = make()?;
    let fd = sealed(b"right")?;
    assert!(
        client
            .grant(&client.socket, &1, &[fd.as_fd()], by())
            .is_err()
    );
    client.injected = Some(facts(Unit::Supervisor, std::process::id()));
    assert!(client.check(INVOCATION, by()).is_err());
    assert_eq!(
        rustix::net::recv(&remote, &mut byte, rustix::net::RecvFlags::DONTWAIT),
        Err(rustix::io::Errno::AGAIN)
    );
    Ok(())
}

#[test]
fn a_second_connection_to_the_same_process_cannot_replace_the_p0_writer_socket() -> Result<()> {
    let (socket, _remote) = pair()?;
    let peer = LivePeer::pin(sockopt::socket_peercred(&socket)?)?;
    let handoff = manager::Handoff::default();
    handoff.remember(&socket, INVOCATION, peer)?;
    let (other, _held) = pair()?;
    assert!(handoff.take(other, INVOCATION).is_err());
    assert!(handoff.take(socket, INVOCATION).is_err());
    Ok(())
}

#[test]
fn p0_refuses_duplicate_storage_and_malformed_requests() -> Result<()> {
    for duplicate in [false, true] {
        let (socket, remote) = pair()?;
        let peer = LivePeer::pin(sockopt::socket_peercred(&socket)?)?;
        let client = Client {
            socket,
            start: ticks(&peer)?,
            peer,
            invocation: INVOCATION,
            refused: std::cell::Cell::new(false),
            injected: Some(facts(Unit::Supervisor, std::process::id())),
        };
        let remote_peer = LivePeer::pin(sockopt::socket_peercred(&remote)?)?;
        send_storage(&remote)?;
        if duplicate {
            send_storage(&remote)?;
        } else {
            wire::send_rights(&remote, b"{bad}", &[], by())?;
        }
        let mut calls = 0;
        assert!(
            client
                .serve_p0(|_, _, _| {
                    calls += 1;
                    roles(false)
                })
                .is_err()
        );
        assert_eq!(calls, 1);
        // Ten required roles (asset anchor at index 9) and the sealed bound.
        manager::receive::<Request, 11>(&remote, &remote_peer, by())?;
        assert!(manager::receive::<Request, 0>(&remote, &remote_peer, by()).is_err());
    }
    Ok(())
}

#[test]
fn shipped_manager_argv_and_capability_pins_match_the_direct_channel() {
    const P0: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/linux/arxcovo-p0-manager.service"
    ));
    const WRITER: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/linux/arxcovo-writer-manager.service"
    ));
    for (endpoint, text) in [(Endpoint::P0, P0), (Endpoint::Writer, WRITER)] {
        let unit = Unit::Manager(endpoint);
        let fields = |key: &str| {
            text.lines()
                .filter_map(|line| line.strip_prefix(key))
                .collect::<Vec<_>>()
        };
        assert_eq!(fields("ExecStart="), [unit.argv().join(" ")]);
        assert_eq!(fields("Type="), ["notify"]);
        assert_eq!(fields("NotifyAccess="), ["main"]);
        assert_eq!(fields("Before="), ["arxd.service"]);
        assert_eq!(fields("TimeoutStartSec="), ["10s"]);
        let (caps, mask) = match endpoint {
            Endpoint::P0 => ("CAP_CHOWN CAP_DAC_READ_SEARCH CAP_SYS_PTRACE", 0x80005),
            Endpoint::Writer => ("CAP_DAC_READ_SEARCH CAP_SYS_PTRACE", 0x80004),
        };
        assert_eq!(fields("CapabilityBoundingSet="), [caps]);
        let mut running = facts(unit, 42);
        running.capabilities = (1 << 2) | (1 << 19) | u64::from(endpoint == Endpoint::P0);
        running
            .generation(&IMAGE, 102, Some((IMAGE.digest, mask)))
            .unwrap();
        assert!(
            running
                .generation(&IMAGE, 102, Some((IMAGE.digest, 0x80006)))
                .is_err()
        );
        assert!(unit.drop_ins().is_empty());
    }
}
