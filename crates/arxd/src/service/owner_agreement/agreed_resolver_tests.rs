use super::super::enrollment_production::tests::{
    FakeDisk, GROUP, PASSWD, expected, image_digest, manifest,
};
use super::super::manager_production::{CANDIDATE, LOOKUP_SYSUSERS, SERVICE};
use super::*;
use crate::service::native::owner_handles::AccountFixture;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Instant,
};

#[test]
fn owner_check_fits_strictly_inside_the_lookup_window() {
    assert_eq!(CHECK_BUDGET, Duration::from_secs(30));
    assert!(CHECK_BUDGET > Duration::ZERO);
    assert!(CHECK_BUDGET.as_nanos() < u128::from(super::super::production::WINDOW));
}

fn agreed(uid: u32) -> Agreement {
    Agreement {
        uid,
        primary_gid: 1000,
        administrative: true,
    }
}

#[test]
fn a_bare_linux_owner_account_refuses() {
    let resolver = AgreedResolver::new(|_, _| Ok(agreed(1000)), Duration::from_secs(5));
    assert_eq!(
        resolver.linux_owner_account("owner").err(),
        Some(Error::Identity)
    );
}

#[test]
fn an_agreement_is_the_only_owner_account() {
    let sites = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&sites);
    let resolver = AgreedResolver::new(
        move |site, until| {
            assert!(until > super::super::enrollment_production::now().unwrap());
            let text = match site {
                Site::Bind(login) => format!("bind {login}"),
                Site::Revalidate(login, id, gid) => format!("revalidate {login} {id} {gid}"),
                Site::Preflight(login, id, gid) => format!("preflight {login} {id} {gid}"),
            };
            seen.lock().unwrap().push(text);
            Ok(agreed(1000))
        },
        Duration::from_secs(5),
    );
    for site in [
        Site::Bind("owner"),
        Site::Revalidate("owner", "1000", 1000),
        Site::Preflight("owner", "1000", 1000),
    ] {
        let account = resolver.resolve_linux_owner(site).unwrap();
        assert_eq!(account.identity, "1000");
        assert_eq!(account.gid, Some(1000));
        assert_eq!(account.kind, AccountKind::User);
        assert!(account.administrative);
    }
    assert_eq!(
        *sites.lock().unwrap(),
        [
            "bind owner",
            "revalidate owner 1000 1000",
            "preflight owner 1000 1000"
        ]
    );
}

#[test]
fn every_refusal_is_identity() {
    for refusal in [
        LookupRefusal::NotEnrolled,
        LookupRefusal::Unavailable,
        LookupRefusal::Disagreement,
        LookupRefusal::Ineligible,
        LookupRefusal::Expired,
    ] {
        let resolver = AgreedResolver::new(move |_, _| Err(refusal), Duration::from_secs(5));
        assert_eq!(
            resolver.resolve_linux_owner(Site::Bind("owner")).err(),
            Some(Error::Identity)
        );
    }
}

#[test]
fn a_check_past_its_cutoff_fails_and_refuses_overlapping_checks() {
    let calls = Arc::new(AtomicUsize::new(0));
    let (release, wait) = mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let counted = Arc::clone(&calls);
    let resolver = AgreedResolver::new(
        move |_, _| {
            if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                let _ = wait.lock().unwrap().recv();
            }
            Ok(agreed(1000))
        },
        Duration::from_millis(50),
    );
    let started = Instant::now();
    assert_eq!(
        resolver
            .resolve_linux_owner(Site::Preflight("owner", "1000", 1000))
            .err(),
        Some(Error::Identity)
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    // The stuck worker still holds the only slot.
    assert_eq!(
        resolver.resolve_linux_owner(Site::Bind("owner")).err(),
        Some(Error::Identity)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    release.send(()).unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    while resolver.bounded.busy() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(resolver.resolve_linux_owner(Site::Bind("owner")).is_ok());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn other_lookups_stay_native() {
    let resolver = AgreedResolver::new(|_, _| Err(LookupRefusal::NotEnrolled), Duration::ZERO);
    assert_eq!(resolver.account("").err(), NativeResolver.account("").err());
    assert_eq!(
        resolver.workspace_safe("/nonexistent/arxcovo-test").ok(),
        NativeResolver
            .workspace_safe("/nonexistent/arxcovo-test")
            .ok()
    );
    assert_eq!(
        resolver.revision("root").ok(),
        NativeResolver.revision("root").ok()
    );
}

fn future() -> Ns {
    super::super::enrollment_production::now().unwrap() + 30_000_000_000
}

#[test]
fn the_candidate_check_refuses_an_unenrolled_release_before_the_bus() {
    let fixture = AccountFixture::new(PASSWD, GROUP);
    let bytes = manifest(image_digest());
    let disk = FakeDisk::release();
    disk.remove(super::super::enrollment_production::MANIFEST);
    let refused = candidate_check(
        &expected(&bytes),
        &fixture,
        disk,
        Site::Bind("owner"),
        future(),
    );
    assert_eq!(refused.err(), Some(LookupRefusal::NotEnrolled));

    // No static lookup identity in the held accounts.
    let plain = AccountFixture::new(
        b"owner:x:1000:1000::/home/owner:/bin/bash\n",
        b"owner:x:1000:\n",
    );
    let refused = candidate_check(
        &expected(&bytes),
        &plain,
        FakeDisk::release(),
        Site::Bind("owner"),
        future(),
    );
    assert_eq!(refused.err(), Some(LookupRefusal::NotEnrolled));

    // An expired cutoff refuses before the accounts are even held.
    let refused = candidate_check(
        &expected(&bytes),
        &fixture,
        FakeDisk::release(),
        Site::Bind("owner"),
        0,
    );
    assert_eq!(refused.err(), Some(LookupRefusal::Custody));

    // A complete release reaches the system bus or the lookup endpoint, which
    // this test host does not serve as the enrolled `arx-lookup.service`.
    let unserved = candidate_check(
        &expected(&bytes),
        &fixture,
        FakeDisk::release(),
        Site::Bind("owner"),
        future(),
    );
    assert_eq!(unserved.err(), Some(LookupRefusal::Unavailable));
}

static EXPECTED: Expected<'static> = Expected {
    manifest: b"",
    lookup_digest: [7; 32],
    candidate: CANDIDATE,
    service: SERVICE,
    sysusers: LOOKUP_SYSUSERS,
};

#[test]
fn the_production_resolver_refuses_on_an_unenrolled_host() {
    let resolver = AgreedResolver::production(&EXPECTED, Duration::from_secs(10));
    assert_eq!(
        resolver.resolve_linux_owner(Site::Bind("owner")).err(),
        Some(Error::Identity)
    );
    assert_eq!(
        resolver.linux_owner_account("owner").err(),
        Some(Error::Identity)
    );
}

#[derive(Default)]
struct Spy {
    ready: usize,
    healthy: usize,
}

impl Host for Spy {
    fn ready(&mut self) -> bool {
        self.ready += 1;
        true
    }
    fn healthy(&mut self) -> bool {
        self.healthy += 1;
        true
    }
}

#[test]
fn the_lookup_seals_itself_before_anything_else() {
    // A failed seal refuses before any read, bind or readiness.
    let mut spy = Spy::default();
    let mut calls = 0;
    let stopped = serve_sealed(&EXPECTED, &mut spy, future(), || {
        calls += 1;
        Err(Missing)
    });
    assert_eq!(stopped, Stopped::Refused(LookupRefusal::Unavailable));
    assert_eq!(calls, 1);
    assert_eq!((spy.ready, spy.healthy), (0, 0));
    // A sealed lookup goes on to enrollment, which this host refuses. The
    // stub stands in for the real seal so the test runner stays unsealed.
    let mut calls = 0;
    let stopped = serve_sealed(&EXPECTED, &mut spy, future(), || {
        calls += 1;
        Ok(())
    });
    assert!(matches!(stopped, Stopped::Refused(_)));
    assert_ne!(stopped, Stopped::Refused(LookupRefusal::Unavailable));
    assert_eq!(calls, 1);
    assert_eq!((spy.ready, spy.healthy), (0, 0));
    // The production entry point passes the real seal.
    let _production: fn(&Expected<'_>, &mut Spy, Ns) -> Stopped = serve_host;
    let source = include_str!("agreed_resolver.rs");
    assert!(source.contains("serve_sealed(expected, host, startup, seal)"));
}

fn verified() -> crate::service::release_manifest::Verified {
    use crate::service::release_manifest::{Manifest, Verified};
    Verified {
        manifest: Manifest {
            b1: [1; 32],
            lookup: [2; 32],
            arxd: [3; 32],
        },
        release: [4; 32],
    }
}

#[test]
fn the_installed_lookup_confirms_its_seal_then_verifies_its_release_before_serving() {
    use crate::service::release_manifest::ReleaseError;
    let mut spy = Spy::default();
    // Unsealed: neither the verifier nor the service body runs.
    let stopped = serve_release(
        &mut spy,
        || Err(Missing),
        || panic!("verified while unsealed"),
        |_, _, _| panic!("served while unsealed"),
    );
    assert_eq!(stopped, Stopped::Refused(LookupRefusal::Unavailable));
    // A refused release never enrolls or serves.
    let stopped = serve_release(
        &mut spy,
        || Ok(()),
        || Err(ReleaseError::UnpinnedReleaseBuild),
        |_, _, _| panic!("served an unverified release"),
    );
    assert_eq!(stopped, Stopped::Refused(LookupRefusal::NotEnrolled));
    assert_eq!((spy.ready, spy.healthy), (0, 0));
    // A verified release serves with exactly its canonical manifest and
    // the manifest's own `arx-lookup` pin, under a future startup cutoff.
    let release = verified();
    let rendered = release.manifest.render();
    let stopped = serve_release(
        &mut spy,
        || Ok(()),
        || Ok(verified()),
        |expected, _, startup| {
            assert_eq!(expected.manifest, rendered.as_bytes());
            assert_eq!(expected.lookup_digest, release.manifest.lookup);
            assert_eq!(expected.candidate.unit, CANDIDATE.unit);
            assert_eq!(expected.candidate.fragment, CANDIDATE.fragment);
            assert_eq!(expected.service.unit, SERVICE.unit);
            assert_eq!(expected.service.fragment, SERVICE.fragment);
            assert_eq!(expected.sysusers, LOOKUP_SYSUSERS);
            assert!(startup > super::super::enrollment_production::now().unwrap());
            Stopped::Listener
        },
    );
    assert_eq!(stopped, Stopped::Listener);
    // The installed entry point confirms the seal, verifies with the
    // lookup's own verifier and never installs a second filter.
    let source = include_str!("agreed_resolver.rs");
    let installed = source
        .split("fn serve_installed")
        .nth(1)
        .and_then(|body| body.split("\n}\n").next())
        .unwrap();
    assert!(installed.contains("confirm_sealed,"));
    assert!(installed.contains("release_manifest::verify_for_lookup"));
    assert!(installed.contains("serve_sealed(expected, host, startup, confirm_sealed)"));
    assert!(!installed.contains("seal()"));
}

#[test]
fn the_service_resolver_fails_closed_on_a_refused_release() {
    use crate::service::release_manifest::ReleaseError;
    for refusal in [
        ReleaseError::UnpinnedReleaseBuild,
        ReleaseError::MalformedManifest,
    ] {
        assert_eq!(service_resolver(|| Err(refusal)).err(), Some(refusal));
        assert!(installed_service_resolver().is_none());
    }
    // `arxd.service` verifies with the running-`arxd` verifier on its
    // initial main thread, and the runtime builds the resolver from that
    // one proof instead of verifying again.
    let bootstrap = include_str!("../unix/bootstrap.rs");
    let verify = bootstrap
        .split("fn verify_release(&self)")
        .nth(1)
        .and_then(|body| body.split("\n    }\n").next())
        .unwrap();
    assert!(verify.contains("release_manifest::verify_running_arxd()"));
    let application = include_str!("../application.rs");
    assert!(application.contains("service_resolver(|| Ok(release))"));
    assert!(!application.contains("verify_running_arxd"));
}

#[test]
fn the_host_disarms_before_readiness_and_after_every_connection() {
    let fired = Arc::new(AtomicUsize::new(0));
    let flag = Arc::clone(&fired);
    let dog = Watchdog::spawn(Box::new(move || {
        flag.fetch_add(1, Ordering::SeqCst);
    }))
    .unwrap();
    let watch = dog.watch();
    let mut spy = Spy::default();
    let mut watched = Watched {
        host: &mut spy,
        manager: ManagerWatch::default(),
        watch: watch.clone(),
    };
    watch.begin(future()).unwrap();
    assert!(watched.ready());
    assert!(watch.armed().is_none());
    for _ in 0..3 {
        watch.begin(future()).unwrap();
        assert!(watched.healthy());
        assert!(watch.armed().is_none());
    }
    // Disarmed even when the manager stops the service.
    let stopped = ManagerWatch::default();
    stopped.set(super::super::manager_production::LOST);
    watched.manager = stopped;
    watch.begin(future()).unwrap();
    assert!(!watched.healthy());
    assert!(watch.armed().is_none());
    drop(watched);
    assert_eq!((spy.ready, spy.healthy), (1, 3));
    assert_eq!(fired.load(Ordering::SeqCst), 0);
}

/// Names the child's handshake socket; set only in the re-executed child.
const SEAL_CHILD: &str = "ARX_LOOKUP_SEAL_CHILD";
/// The child's one-byte report that its seal is installed.
const SEALED: u8 = b'S';
/// The parent's one-byte order to attempt the exec.
const EXEC: u8 = b'X';

/// The re-executed child, killed and reaped on every exit path unless the
/// test already reaped it.
struct Reaped(Option<std::process::Child>);

impl Reaped {
    /// Wait for the child's exit until `deadline`; a child still running then
    /// is killed and reaped, and the test fails.
    fn wait(&mut self, deadline: Instant) -> std::process::ExitStatus {
        let child = self.0.as_mut().expect("child");
        loop {
            if let Some(status) = child.try_wait().expect("try_wait") {
                self.0 = None;
                return status;
            }
            assert!(Instant::now() < deadline, "the sealed child never exited");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Reaped {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Real kernel evidence for Option 1A, in a re-executed copy of this test
/// binary so the runner itself is never sealed: the production seal reports
/// `NoNewPrivs: 1` and `Seccomp: 2` to an outside reader, and a later exec
/// is killed (`SIGSYS`). The two sides meet on a dedicated Unix socket, not
/// on stdout, which libtest also writes to.
#[test]
fn the_production_seal_kills_any_later_exec() {
    use std::io::{ErrorKind, Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Command, Stdio};

    if let Some(path) = std::env::var_os(SEAL_CHILD) {
        let mut parent = UnixStream::connect(path).expect("connect");
        parent
            .set_read_timeout(Some(Duration::from_secs(20)))
            .expect("timeout");
        seal().expect("seal");
        parent.write_all(&[SEALED]).expect("report");
        let mut order = [0; 1];
        parent.read_exact(&mut order).expect("order");
        assert_eq!(order, [EXEC]);
        let error = Command::new("/bin/true").exec();
        // Unreachable under the seal: the exec is killed, not refused.
        eprintln!("exec returned: {error}");
        std::process::exit(3);
    }
    let dir = std::env::temp_dir().join(format!("arx-seal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let socket = dir.join("s");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let path = module_path!();
    let name = format!(
        "{}::the_production_seal_kills_any_later_exec",
        path.split_once("::").map_or(path, |(_, rest)| rest)
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut child = Reaped(Some(
        Command::new(std::env::current_exe().unwrap())
            .args([name.as_str(), "--exact", "--nocapture", "--test-threads=1"])
            .env(SEAL_CHILD, &socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    ));
    let pid = child.0.as_ref().unwrap().id();
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "the child never connected");
                assert!(
                    child.0.as_mut().unwrap().try_wait().unwrap().is_none(),
                    "the child exited before connecting"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("accept: {error}"),
        }
    };
    let _ = std::fs::remove_dir_all(&dir);
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
        .unwrap();
    let mut report = [0; 1];
    stream
        .read_exact(&mut report)
        .expect("the child never reported its seal");
    assert_eq!(report, [SEALED]);
    // `arxd`'s own every-sample evidence, read from outside the child.
    let status = HostDisk.status(pid).unwrap();
    let facts = status_facts(&status).unwrap();
    assert_eq!(facts.pid, pid);
    assert!(facts.nnp && facts.seccomp == Some(2) && sealed(&facts));
    stream.write_all(&[EXEC]).unwrap();
    let exit = child.wait(deadline);
    assert_eq!(exit.signal(), Some(libc::SIGSYS), "{exit:?}");
}

#[test]
fn the_lookup_service_refuses_before_binding_or_readiness_unless_enrolled() {
    let mut spy = Spy::default();
    // Only the enrolled static identity may serve, whatever the files say.
    let fixture = AccountFixture::new(PASSWD, GROUP);
    let bytes = manifest(image_digest());
    let dog = Watchdog::spawn(Box::new(|| panic!("armed while refusing"))).unwrap();
    let stopped = serve_enrolled(
        &expected(&bytes),
        (fixture, FakeDisk::release()),
        &dog.watch(),
        &mut spy,
        future(),
    );
    assert_eq!(stopped, Stopped::Refused(LookupRefusal::NotEnrolled));
    assert!(dog.watch().armed().is_none());
    assert_eq!((spy.ready, spy.healthy), (0, 0));
}

#[test]
fn a_manager_owner_change_stops_the_service_at_its_next_health_check() {
    let mut spy = Spy::default();
    let manager = ManagerWatch::default();
    let dog = Watchdog::spawn(Box::new(|| {})).unwrap();
    let mut watched = Watched {
        host: &mut spy,
        manager: manager.clone(),
        watch: dog.watch(),
    };
    assert!(watched.ready() && watched.healthy());
    // daemon-reexec: the pinned owner can never match again.
    manager.set(super::super::manager_production::REEXEC);
    assert!(!watched.healthy());
    drop(watched);
    assert_eq!((spy.ready, spy.healthy), (1, 1));
    // A lost bus stream stops it too.
    let lost = ManagerWatch::default();
    lost.set(super::super::manager_production::LOST);
    let mut watched = Watched {
        host: &mut spy,
        manager: lost,
        watch: dog.watch(),
    };
    assert!(!watched.healthy());
}

#[test]
fn exec_stop_post_stays_lookup_free() {
    let ordinary = include_str!("../native/ordinary.rs");
    for forbidden in [
        "owner_agreement",
        "account_lookup",
        "AgreedResolver",
        "resolve_linux_owner",
        "linux_owner_account",
        "arxcovo-lookup",
        "NativeResolver",
        "Resolver",
    ] {
        assert!(!ordinary.contains(forbidden), "{forbidden}");
    }
    let cleanup = ordinary
        .split("fn manager_cleanup")
        .nth(1)
        .and_then(|body| body.split("\n}\n").next())
        .unwrap();
    assert!(cleanup.contains("check_stop") && cleanup.contains("cleanup_in"));
}
