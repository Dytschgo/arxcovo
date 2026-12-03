use super::*;
use std::{sync::mpsc::RecvTimeoutError, task::Poll, time::Duration};

const VM: Id = [7; 16];

fn origin() -> Origin {
    Origin {
        origin_generation: [1; 16],
        generation: [1; 16],
        boot: [2; 16],
        port: NonZeroU16::new(ORIGIN_PORT_FIRST).unwrap(),
        ca_path: PathBuf::new(),
        ca_receipt: ArtifactPin {
            size: 1,
            sha256: [1; 32],
        },
        retired: Retirement::default(),
    }
}

fn admitted(publication: &Publication) -> u64 {
    let ticket = publication.register(VM, "alpha", "nonce").unwrap();
    publication.admitted(ticket.generation);
    ticket.generation
}

fn permit<'a>(
    publication: &'a Publication,
    generation: u64,
    origin: &'a Origin,
    shutdown: &'a Shutdown,
) -> Permit<'a> {
    Permit {
        publication,
        generation,
        origin,
        shutdown,
        possibly: std::sync::atomic::AtomicBool::default(),
    }
}

type Transition = fn(&Publication, &Origin, &Shutdown);

fn owner_revocation(publication: &Publication, _: &Origin, _: &Shutdown) {
    let _ = publication.revoke_owned("alpha", VM);
}

fn shutdown_seal(publication: &Publication, _: &Origin, shutdown: &Shutdown) {
    publication.seal(shutdown);
}

fn origin_retirement(_: &Publication, origin: &Origin, _: &Shutdown) {
    origin.retired.retire();
}

const TRANSITIONS: [(&str, Transition); 3] = [
    ("owner revocation", owner_revocation),
    ("shutdown seal", shutdown_seal),
    ("origin retirement", origin_retirement),
];

#[test]
fn a_preceding_transition_withholds_the_first_write() {
    for (name, transition) in TRANSITIONS {
        let (publication, origin, shutdown) =
            (Publication::default(), origin(), Shutdown::default());
        let generation = admitted(&publication);
        transition(&publication, &origin, &shutdown);
        let permit = permit(&publication, generation, &origin, &shutdown);
        let mut written = false;
        let result = Submission::with(&permit).first_write(|| {
            written = true;
            Poll::Ready(Ok(1))
        });
        assert!(
            matches!(result, Poll::Ready(Err(_))),
            "{name}: a first write passed"
        );
        assert!(!written, "{name}: the transport was written");
        assert_eq!(permit.sent(), Sent::Never, "{name}");
    }
}

#[test]
fn a_transition_waits_for_an_in_flight_first_write_and_finds_it_sent() {
    for (name, transition) in TRANSITIONS {
        let (publication, origin, shutdown) =
            (Publication::default(), origin(), Shutdown::default());
        let generation = admitted(&publication);
        let permit = permit(&publication, generation, &origin, &shutdown);
        std::thread::scope(|scope| {
            let (done, finished) = std::sync::mpsc::channel();
            let mut transitioning = None;
            let result = Submission::with(&permit).first_write(|| {
                let (publication, origin, shutdown) = (&publication, &origin, &shutdown);
                transitioning = Some(scope.spawn(move || {
                    transition(publication, origin, shutdown);
                    done.send(()).unwrap();
                }));
                // The write is in flight: the transition must wait.
                assert!(
                    matches!(
                        finished.recv_timeout(Duration::from_millis(100)),
                        Err(RecvTimeoutError::Timeout)
                    ),
                    "{name} passed an in-flight first write"
                );
                Poll::Ready(Ok(1))
            });
            assert!(matches!(result, Poll::Ready(Ok(1))), "{name}");
            finished
                .recv_timeout(Duration::from_secs(5))
                .expect("the transition never completed");
            transitioning.unwrap().join().unwrap();
        });
        // The accepted byte is never reclassified, and nothing new passes.
        assert_eq!(permit.sent(), Sent::Possibly, "{name}");
        let later = self::permit(&publication, generation, &origin, &shutdown);
        let result = Submission::with(&later).first_write(|| Poll::Ready(Ok(1)));
        assert!(
            matches!(result, Poll::Ready(Err(_))),
            "{name}: a later first write passed"
        );
    }
}

#[test]
fn revocation_records_one_coalesced_stop_obligation_per_generation() {
    let publication = Publication::default();
    let generation = admitted(&publication);
    // Another principal never matches.
    assert!(publication.revoke_owned("beta", VM).is_empty());
    assert_eq!(publication.revoke_owned("alpha", VM), vec![generation]);
    assert!(publication.owner_cancelled("nonce"));
    // Repeated requests coalesce while it is requested.
    assert!(publication.revoke_owned("alpha", VM).is_empty());
    assert!(publication.revoke(VM).is_empty());
    assert_eq!(publication.stop_obligations(), 1);
    // A failed attempt is requested again by the next revocation.
    publication
        .activations()
        .stops
        .insert(generation, Stop::Failed);
    assert_eq!(publication.revoke_owned("alpha", VM), vec![generation]);
    assert_eq!(publication.stop_obligations(), 1);
    // After the seal no revocation records an obligation and nothing
    // registers.
    publication.activations().stops.clear();
    publication.seal(&Shutdown::default());
    assert!(publication.revoke_owned("alpha", VM).is_empty());
    assert_eq!(publication.stop_obligations(), 0);
    assert!(publication.register(VM, "alpha", "later").is_none());
}

#[test]
fn profile_hostname_and_route_slot_bounds_are_enforced() {
    let host = [9; 16];
    let zone = "b".repeat(32);

    // Empty hostnames list is rejected.
    let empty = Profile::synthetic_multi(host, "site", &[], Some("example.invalid"), &zone);
    assert!(empty.validate_binding().is_err());

    // 8 sorted unique in-zone hostnames succeed.
    let eight = [
        "a.example.invalid",
        "b.example.invalid",
        "c.example.invalid",
        "d.example.invalid",
        "e.example.invalid",
        "f.example.invalid",
        "g.example.invalid",
        "h.example.invalid",
    ];
    let valid8 = Profile::synthetic_multi(host, "site", &eight, Some("example.invalid"), &zone);
    assert!(valid8.validate_binding().is_ok());

    // 9 hostnames exceed MAX_HOSTNAMES and are rejected.
    let nine = [
        "a.example.invalid",
        "b.example.invalid",
        "c.example.invalid",
        "d.example.invalid",
        "e.example.invalid",
        "f.example.invalid",
        "g.example.invalid",
        "h.example.invalid",
        "i.example.invalid",
    ];
    let invalid9 = Profile::synthetic_multi(host, "site", &nine, Some("example.invalid"), &zone);
    assert!(invalid9.validate_binding().is_err());

    // Unsorted and duplicate lists are rejected.
    let unsorted = Profile::synthetic_multi(
        host,
        "site",
        &["b.example.invalid", "a.example.invalid"],
        Some("example.invalid"),
        &zone,
    );
    assert!(unsorted.validate_binding().is_err());
    let dup = Profile::synthetic_multi(
        host,
        "site",
        &["a.example.invalid", "a.example.invalid"],
        Some("example.invalid"),
        &zone,
    );
    assert!(dup.validate_binding().is_err());

    // Cross-zone hostname is rejected.
    let cross_zone = Profile::synthetic_multi(
        host,
        "site",
        &["a.example.invalid", "b.other.invalid"],
        Some("example.invalid"),
        &zone,
    );
    assert!(cross_zone.validate_binding().is_err());

    // Route bindings must match hostnames 1:1 with unique slots 0..32.
    let with_routes = Profile::synthetic_multi(
        host,
        "site",
        &["api.example.invalid", "app.example.invalid"],
        Some("example.invalid"),
        &zone,
    )
    .with_routes(vec![
        RouteBinding {
            hostname: Hostname::parse("api.example.invalid").unwrap(),
            project_id: "proj-a".into(),
            service: "api".into(),
            project_slot: 0,
            service_index: 0,
            route_slot: 0,
        },
        RouteBinding {
            hostname: Hostname::parse("app.example.invalid").unwrap(),
            project_id: "proj-a".into(),
            service: "web".into(),
            project_slot: 0,
            service_index: 1,
            route_slot: 1,
        },
    ]);
    assert!(with_routes.validate_binding().is_ok());

    // Duplicate route_slot is rejected.
    let slot_collision = Profile::synthetic_multi(
        host,
        "site",
        &["api.example.invalid", "app.example.invalid"],
        Some("example.invalid"),
        &zone,
    )
    .with_routes(vec![
        RouteBinding {
            hostname: Hostname::parse("api.example.invalid").unwrap(),
            project_id: "proj-a".into(),
            service: "api".into(),
            project_slot: 0,
            service_index: 0,
            route_slot: 3,
        },
        RouteBinding {
            hostname: Hostname::parse("app.example.invalid").unwrap(),
            project_id: "proj-b".into(),
            service: "web".into(),
            project_slot: 1,
            service_index: 0,
            route_slot: 3,
        },
    ]);
    assert!(slot_collision.validate_binding().is_err());

    // Out-of-range route_slot (>= 32) is rejected.
    let bad_slot = Profile::synthetic_multi(
        host,
        "site",
        &["api.example.invalid"],
        Some("example.invalid"),
        &zone,
    )
    .with_routes(vec![RouteBinding {
        hostname: Hostname::parse("api.example.invalid").unwrap(),
        project_id: "proj-a".into(),
        service: "api".into(),
        project_slot: 0,
        service_index: 0,
        route_slot: 32,
    }]);
    assert!(bad_slot.validate_binding().is_err());
}
