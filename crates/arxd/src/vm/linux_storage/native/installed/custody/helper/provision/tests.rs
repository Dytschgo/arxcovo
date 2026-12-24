//! Exercise the production packet handlers over independent, credential-bearing
//! seqpacket pairs. Only unit launches, the live mount and process IDs are fixtures.
#![forbid(unsafe_code)]

use super::super::resource::{ResourceCommand, fd_identity, sealed_bytes};
use super::*;
use crate::vm::linux_storage::{
    clone::writer::ClaimAllocation,
    native::{
        installed::DirectoryPins,
        lease::{VolumeFacts, tests::live},
    },
};
use rustix::net::sockopt;
use std::{
    os::unix::net::UnixDatagram,
    sync::Mutex,
    thread::{self, JoinHandle},
};

fn by() -> Instant {
    Instant::now() + TIMEOUT
}

fn peer(socket: &OwnedFd) -> Result<LivePeer> {
    LivePeer::pin(sockopt::socket_peercred(socket)?)
}

#[derive(Default)]
struct Fixture {
    threads: Mutex<Vec<JoinHandle<Result<()>>>>,
    drained: Mutex<Vec<String>>,
    /// A writer or observer unit that is still populated.
    unsettled: std::cell::Cell<bool>,
}

fn observer_client(socket: OwnedFd, invocation: Id) -> Result<()> {
    let root = peer(&socket)?;
    let request = stock::Request {
        version: 1,
        role: Role::QuotaObserver,
        invocation,
        challenge: [11; 16],
    };
    manager::send_record(&socket, &request, &[], by())?;
    let (echo, [manifest, view, key, datagram]): (stock::Request, _) =
        manager::receive(&socket, &root, by())?;
    ensure!(echo == request, UNCONFIRMED);
    let grant: stock::observer::Grant = serde_json::from_slice(&sealed_bytes(&manifest, 16_384)?)?;
    assert_eq!(grant.observer, invocation);
    assert_eq!(fd_identity(&datagram)?, grant.socket);
    assert_eq!(
        fs::FileType::from_raw_mode(fs::fstat(&view)?.st_mode),
        fs::FileType::Directory
    );
    let secret = sealed_bytes(&key, 32)?;
    assert_eq!(secret.len(), 32);
    grant.pin(invocation, (grant.profile.owner, grant.profile.scope.1))?;
    if let Some(setup) = grant.setup {
        let ack = setup.observer(
            &grant.ticket,
            grant.allocation,
            &grant.profile,
            grant.socket,
            &secret,
        )?;
        manager::send_record(&socket, &ack, &[], by())?;
    } else {
        manager::send_record(&socket, &grant.ticket, &[], by())?;
        manager::send_record(
            &socket,
            &ClaimAllocation {
                live_objects: 1,
                charged_bytes: 4096,
            },
            &[],
            by(),
        )?;
    }
    Ok(())
}

impl resources::Host for Fixture {
    fn reconcile(&self, _: Instant) -> Result<()> {
        ensure!(!self.unsettled.get(), UNCONFIRMED);
        Ok(())
    }
    fn roles(&self, _: Id) -> Result<Vec<OwnedFd>> {
        Ok(vec![File::open("/")?.into(), File::open("/proc")?.into()])
    }
    fn writer(&self, _: resource::Ticket, _: Instant) -> Result<(ProfilePins, LivePeer)> {
        Ok((pair::tests::setup().profile, peer(&activation::pair()?.0)?))
    }
    fn outer(&self) -> Result<OwnedFd> {
        Ok(fs::open(
            "/",
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
    }
    fn view(&self) -> Result<(DirectoryPins, OwnedFd)> {
        Ok((
            DirectoryPins {
                identity: (7, (7, 2), 1),
                path: "/".into(),
            },
            File::open("/")?.into(),
        ))
    }
    fn margin(&self) -> u64 {
        4096
    }
    fn launch(&self, grant: &mut stock::observer::Grant, _: Instant) -> Result<observer::Observer> {
        let (control, socket) = activation::pair()?;
        let invocation = if grant.setup.is_some() {
            [99; 16]
        } else {
            [98; 16]
        };
        grant.observer = invocation;
        self.threads
            .lock()
            .unwrap()
            .push(thread::spawn(move || observer_client(socket, invocation)));
        Ok(observer::Observer {
            process: peer(&control)?,
            control,
            name: hex::encode(invocation),
        })
    }
    fn drain(&self, observer: observer::Observer, _: Instant) -> Result<()> {
        self.drained.lock().unwrap().push(observer.name);
        Ok(())
    }
    fn exited(&self, _: &LivePeer, _: Instant) -> Result<()> {
        Ok(())
    }
    fn volume(&self) -> Result<VolumeFacts> {
        Ok(live())
    }
    fn media(&self, bound: pair::Bound, _: Instant) -> Result<(media::Manifest, [OwnedFd; 3])> {
        use sha2::{Digest, Sha256};
        let pins = [1u8, 2, 3].map(|b| ArtifactPin {
            size: 1,
            sha256: Sha256::digest([b]).into(),
        });
        let [a, b, c] = [1u8, 2, 3].map(|b| seal(|file| Ok(file.write_all(&[b])?)));
        Ok((
            media::Manifest {
                ticket: bound.ticket,
                allocation: bound.allocation,
                golden: [pins[2], pins[1]],
                pins,
            },
            [a?, b?, c?],
        ))
    }
}

#[test]
fn activation_lease_observer_turnover_media_and_drain() -> Result<()> {
    let host = Fixture::default();
    let (client, server) = activation::pair()?;
    let root = peer(&client)?;
    let writer = peer(&server)?;
    let fixture = pair::tests::setup();
    let bound = fixture.bound;
    let ticket = bound.ticket;
    let supervisor = ticket.supervisor;
    let scope = ticket.scope;
    let mut session = resources::Session::new(supervisor);
    let issue = |session: &mut resources::Session, cmd: ResourceCommand| -> Result<()> {
        manager::send_record(&client, &cmd, &[], by())?;
        session.command(&host, &server, &writer, by())
    };
    let challenge = [91; 16];
    issue(
        &mut session,
        ResourceCommand::Reconcile {
            supervisor,
            challenge,
        },
    )?;
    let (proof, []): (resource::Reconciled, _) = manager::receive(&client, &root, by())?;
    assert!(proof.observers_drained && proof.references_closed && proof.previous_leases_revoked);
    assert_eq!((proof.supervisor, proof.challenge), (supervisor, challenge));
    issue(
        &mut session,
        ResourceCommand::ScopeRoles {
            supervisor,
            scope,
            challenge,
        },
    )?;
    let (roles, [anchor, runtime]): (resource::RoleReply, _) =
        manager::receive(&client, &root, by())?;
    assert_eq!(
        (roles.supervisor, roles.scope, roles.challenge),
        (supervisor, scope, challenge)
    );
    assert_ne!(fd_identity(&anchor)?, fd_identity(&runtime)?);
    issue(
        &mut session,
        ResourceCommand::Provision {
            ticket,
            allocation: None,
        },
    )?;
    let (echo, [outer, volume, quota, key, manifest]): (resource::Ticket, _) =
        manager::receive(&client, &root, by())?;
    assert_eq!(ticket, echo);
    assert!(fs::fcntl_getfl(&outer)?.contains(OFlags::PATH));
    let profile: resource::ScopedProfile =
        serde_json::from_slice(&sealed_bytes(&manifest, 16_384)?)?;
    assert_eq!(profile.profile, fixture.profile);
    assert_eq!(profile.quota_socket, fd_identity(&quota)?);
    assert_eq!(profile.volume_socket, fd_identity(&volume)?);
    assert_eq!(sealed_bytes(&key, 32)?.len(), 32);
    let nonce = [77; 16];
    manager::send_record(&volume, &resource::Observe { ticket, nonce }, &[], by())?;
    session.sample(&host, by())?;
    let (sample, []): (resource::Sample, _) = manager::receive(&volume, &root, by())?;
    assert_eq!(
        (sample.ticket, sample.nonce, sample.facts),
        (ticket, nonce, live())
    );
    drop((outer, volume, quota, key, manifest));
    let (a, b) = UnixDatagram::pair()?;
    let (secret, digest) = pair::key()?;
    let setup = pair::Setup::new(bound, fixture.profile, (&a, &b), digest, by())?;
    manager::send_record(
        &client,
        &ResourceCommand::BoundObserver {
            setup: Box::new(setup),
        },
        &[b.as_fd(), secret.as_fd()],
        by(),
    )?;
    session.command(&host, &server, &writer, by())?;
    let (ack, []): (pair::Ack, _) = manager::receive(&client, &root, by())?;
    assert!(
        ack == pair::Ack::Observer {
            setup: Box::new(setup)
        }
    );
    issue(&mut session, ResourceCommand::RetireAdmission { bound })?;
    let (retired, []): (pair::Ack, _) = manager::receive(&client, &root, by())?;
    assert!(retired == pair::Ack::Retired { bound });
    assert_eq!(*host.drained.lock().unwrap(), [hex::encode([98; 16])]);
    issue(&mut session, ResourceCommand::CloneMedia { bound })?;
    let (reply, files): (media::Manifest, [OwnedFd; 3]) = manager::receive(&client, &root, by())?;
    assert_eq!((reply.ticket, reply.allocation), (ticket, bound.allocation));
    for (fd, n) in files.iter().zip(1..=3) {
        assert_eq!(sealed_bytes(fd, 1)?, [n]);
    }
    issue(&mut session, ResourceCommand::Revoke { ticket })?;
    let (revoked, []): (resource::Revoked, _) = manager::receive(&client, &root, by())?;
    assert!(revoked.ticket == ticket && revoked.references_closed && revoked.observer_drained);
    assert_eq!(
        *host.drained.lock().unwrap(),
        [hex::encode([98; 16]), hex::encode([99; 16])]
    );
    assert!(issue(&mut session, ResourceCommand::CloneMedia { bound }).is_err());
    for handle in host.threads.into_inner().unwrap() {
        handle.join().unwrap()?;
    }
    Ok(())
}

#[test]
fn extra_rights_or_a_foreign_supervisor_never_reconcile() -> Result<()> {
    let host = Fixture::default();
    let (client, server) = activation::pair()?;
    let peer = peer(&server)?;
    let mut session = resources::Session::new([42; 16]);
    for supervisor in [[42; 16], [43; 16]] {
        let extra = File::open("/")?;
        let rights = (supervisor == [42; 16]).then_some(extra.as_fd());
        manager::send_record(
            &client,
            &ResourceCommand::Reconcile {
                supervisor,
                challenge: [11; 16],
            },
            rights.as_slice(),
            by(),
        )?;
        assert!(session.command(&host, &server, &peer, by()).is_err());
    }
    assert_eq!(
        p0_entry(&["linux-test-p0-manager".into(), "--unit".into()]),
        Some(2)
    );
    assert_eq!(p0_entry(&["linux-test-writer-manager".into()]), None);
    Ok(())
}

#[test]
fn an_unsettled_unit_yields_neither_a_reconciliation_nor_scope_roles() -> Result<()> {
    let host = Fixture::default();
    let (client, server) = activation::pair()?;
    let writer = peer(&server)?;
    let (supervisor, scope, challenge) = ([42; 16], [43; 16], [44; 16]);
    let mut session = resources::Session::new(supervisor);
    for unsettled in [true, false] {
        host.unsettled.set(unsettled);
        for command in [
            ResourceCommand::Reconcile {
                supervisor,
                challenge,
            },
            ResourceCommand::ScopeRoles {
                supervisor,
                scope,
                challenge,
            },
        ] {
            manager::send_record(&client, &command, &[], by())?;
            let served = session.command(&host, &server, &writer, by());
            assert_eq!(served.is_err(), unsettled);
            let answered =
                rustix::net::recv(&client, &mut [0; 1024], rustix::net::RecvFlags::DONTWAIT);
            assert_eq!(answered.is_err(), unsettled, "{answered:?}");
        }
    }
    Ok(())
}

#[test]
fn sealed_media_rejects_truncation_drift_and_expired_copies() -> Result<()> {
    use sha2::{Digest, Sha256};
    use std::io::Seek;
    let mut input = tempfile::tempfile()?;
    let body = b"linked disk fixture";
    input.write_all(body)?;
    let pin = ArtifactPin {
        size: body.len().try_into()?,
        sha256: Sha256::digest(body).into(),
    };
    input.rewind()?;
    let result = sealed_copy(&mut input, pin, by())?;
    assert_eq!(sealed_bytes(&result, 64)?, body);
    for invalid in [
        ArtifactPin {
            size: pin.size + 1,
            ..pin
        },
        ArtifactPin {
            sha256: [0; 32],
            ..pin
        },
    ] {
        input.rewind()?;
        assert!(sealed_copy(&mut input, invalid, by()).is_err());
    }
    input.rewind()?;
    assert!(sealed_copy(&mut input, pin, Instant::now()).is_err());
    Ok(())
}

#[test]
fn packaged_activation_and_scope_templates_are_confined() {
    const SOCKET: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/linux/arxcovo-writer-provision.socket"
    ));
    const BRIDGE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/linux/arxcovo-writer-provision@.service"
    ));
    const OBSERVER: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/linux/arxcovo-linux-test-quota-observer.service"
    ));
    const WRITER: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/linux/arxcovo-linux-test-writer@.service"
    ));
    for field in [
        "ListenSequentialPacket=/run/arxcovo-provision/writer.sock",
        "Accept=yes",
        "DirectoryMode=0700",
        "SocketMode=0600",
        "PassCredentials=yes",
    ] {
        assert!(SOCKET.lines().any(|line| line == field));
    }
    for field in [
        "StandardInput=socket",
        "StandardOutput=socket",
        "ExecStart=/usr/local/libexec/arxcovo/arxd linux-test-writer-provision",
    ] {
        assert!(BRIDGE.lines().any(|line| line == field));
    }
    // ADR 0100: only the manager-started setpriv replaces the kernel group
    // list. systemd's own group setup would add the primary and NSS groups.
    const SETPRIV: &str = "ExecStart=!/usr/bin/setpriv --reuid=@OWNER_UID@ \
        --regid=@OWNER_GID@ --groups=@CLAIM_GID@ --inh-caps=-all --ambient-caps=-all \
        --bounding-set=-all --no-new-privs -- /usr/local/libexec/arxcovo/arxd ";
    for (unit, entry) in [
        (OBSERVER, "linux-test-observer-activation"),
        (WRITER, "linux-test-writer-helper"),
    ] {
        for field in [
            "User=@OWNER_UID@",
            "Group=@OWNER_GID@",
            "NoNewPrivileges=yes",
            "AmbientCapabilities=",
            "CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_SETPCAP",
            "Restart=no",
            "Slice=arxcovo.slice",
            "StandardInput=null",
        ] {
            assert_eq!(unit.lines().filter(|line| *line == field).count(), 1);
        }
        let starts: Vec<_> = unit
            .lines()
            .filter(|line| line.starts_with("Exec"))
            .collect();
        assert_eq!(starts, [format!("{SETPRIV}{entry}")]);
        for refused in [
            "SupplementaryGroups",
            "CapabilityBoundingSet=\n",
            "DynamicUser",
            "PermissionsStartOnly",
            "+/",
            "!!",
            "@ROLE_ENTRY@",
            "@GROUP_OPTION@",
        ] {
            assert!(!unit.contains(refused), "{refused}");
        }
        assert_eq!(
            unit.lines()
                .filter(|line| line.starts_with("CapabilityBoundingSet=")
                    || line.starts_with("AmbientCapabilities="))
                .count(),
            2
        );
    }
    assert!(OBSERVER.contains("Environment=ARXCOVO_OBSERVER_SCOPE=@SCOPE@"));
    assert!(WRITER.contains("Environment=ARXCOVO_WRITER_SCOPE=@SCOPE@"));
}
