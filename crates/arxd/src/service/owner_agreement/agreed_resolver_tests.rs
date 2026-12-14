use super::super::enrollment_production::tests::{
    FakeDisk, GROUP, PASSWD, expected, image_digest, manifest,
};
use super::super::manager_production::{CANDIDATE, LOOKUP_SYSUSERS, SERVICE};
use super::*;
use crate::service::native::owner_handles::AccountFixture;
use std::{
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Instant,
};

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
fn the_lookup_service_refuses_before_binding_or_readiness_unless_enrolled() {
    let mut spy = Spy::default();
    assert!(matches!(
        serve_host(&EXPECTED, &mut spy, future()),
        Stopped::Refused(_)
    ));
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
    let mut watched = Watched {
        host: &mut spy,
        manager: manager.clone(),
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
