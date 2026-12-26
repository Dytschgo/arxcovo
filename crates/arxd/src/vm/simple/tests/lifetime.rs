use super::*;

fn extend(host: &Arc<Host>, vm: &str, seconds: u32) -> Result<Value, String> {
    let args = json!({"vm_id": vm, "lifetime_seconds": seconds});
    call(host, tools::EXTEND, &args)
}

fn expires_in(status: &Value) -> u64 {
    status["expires_in_seconds"].as_u64().unwrap()
}

const EXPIRED: &str = "lifetime limit reached";

#[test]
fn an_extension_counts_from_creation_and_never_shortens() {
    let (_setup, host, vm) = running_host();
    let status = || call(&host, tools::STATUS, &json!({})).unwrap();
    assert_eq!(status()["lifetime_seconds"], 3600);
    assert!((3500..=3600).contains(&expires_in(&status())));

    // Ten minutes later on both clocks, so a total is not an addition.
    host.edit_lease(|lease| {
        lease.wall -= Duration::from_mins(10);
        lease.monotonic -= Duration::from_mins(10);
    });
    for _ in 0..3 {
        let extended = extend(&host, &vm, 7200).unwrap();
        assert_eq!(
            (
                &extended["vm_id"],
                &extended["state"],
                &extended["lifetime_seconds"]
            ),
            (&json!(vm), &json!("running"), &json!(7200))
        );
        assert!((6500..=6600).contains(&expires_in(&extended)), "{extended}");
    }

    for bad in [
        json!({"vm_id": vm}),
        json!({"lifetime_seconds": 7300}),
        json!({"vm_id": vm, "lifetime_seconds": 0}),
        json!({"vm_id": vm, "lifetime_seconds": 59}),
        json!({"vm_id": vm, "lifetime_seconds": -7300}),
        json!({"vm_id": vm, "lifetime_seconds": 7300.5}),
        json!({"vm_id": vm, "lifetime_seconds": "7300"}),
        json!({"vm_id": vm, "lifetime_seconds": null}),
        json!({"vm_id": vm, "lifetime_seconds": 14_401}),
        json!({"vm_id": vm, "lifetime_seconds": u64::MAX}),
        json!({"vm_id": vm, "lifetime_seconds": 7300, "force": true}),
        json!({"vm_id": "../state", "lifetime_seconds": 7300}),
        json!({"vm_id": "ab".repeat(16), "lifetime_seconds": 7300}),
    ] {
        assert!(call(&host, tools::EXTEND, &bad).is_err(), "{bad}");
    }
    for shorter in [60, 7199] {
        let refused = extend(&host, &vm, shorter).unwrap_err();
        assert!(refused.contains("7200 seconds already"), "{refused}");
    }
    assert_eq!(status()["lifetime_seconds"], 7200);

    // The limit holds for the total, however often it is asked for.
    for _ in 0..3 {
        let most = extend(&host, &vm, 14_400).unwrap();
        assert!((13_700..=13_800).contains(&expires_in(&most)), "{most}");
        assert!(extend(&host, &vm, 14_401).is_err());
    }
    host.shutdown().unwrap();
    assert!(extend(&host, &vm, 14_400).is_err());
}

#[test]
fn an_extended_vm_outlives_its_first_limit_and_ends_at_the_new_one() {
    let edits: [fn(&mut Lease, Duration); 2] = [
        |lease, by| lease.wall -= by,
        |lease, by| lease.monotonic -= by,
    ];
    for one_clock in edits {
        let (setup, host, vm) = running_host();
        extend(&host, &vm, 7200).unwrap();
        host.edit_lease(|lease| {
            for edit in edits {
                edit(lease, Duration::from_mins(65));
            }
        });
        // Several looks at the clock later.
        std::thread::sleep(Duration::from_millis(500));
        let args = json!({"vm_id": vm, "script": "id"});
        assert_eq!(call(&host, tools::RUN, &args).unwrap()["status"], "exited");

        // The reply goes by the clock that ends the VM first.
        host.edit_lease(|lease| one_clock(lease, Duration::from_mins(20)));
        let status = call(&host, tools::STATUS, &json!({})).unwrap();
        assert!((2000..=2100).contains(&expires_in(&status)), "{status}");
        let again = extend(&host, &vm, 7200).unwrap();
        assert!((2000..=2100).contains(&expires_in(&again)), "{again}");

        host.edit_lease(|lease| one_clock(lease, Duration::from_mins(35)));
        // At once, so mostly before the VM's own thread has noticed.
        let refused = extend(&host, &vm, 14_400).unwrap_err();
        assert!(!refused.contains(setup.root.path().to_str().unwrap()));
        // Setting the clock back does not bring the VM back.
        host.edit_lease(|lease| {
            lease.wall += Duration::from_hours(1);
            lease.monotonic += Duration::from_hours(1);
        });
        assert_eq!(ended(&host).state, State::Removed(EXPIRED.into()));
        assert!(names(&setup.state().join("vms")).is_empty());
        let refused = extend(&host, &vm, 14_400).unwrap_err();
        assert_eq!(refused, "the VM is not running (removed)");
    }
}

/// A clock that is set back gives no more time than the other one has left.
#[test]
fn a_clock_set_back_does_not_prolong_the_lease() {
    let (_setup, host, vm) = running_host();
    host.edit_lease(|lease| lease.wall += Duration::from_hours(10));
    let extended = extend(&host, &vm, 7200).unwrap();
    assert!((7100..=7200).contains(&expires_in(&extended)), "{extended}");
    host.edit_lease(|lease| lease.monotonic = Instant::now());
    assert_eq!(ended(&host).state, State::Removed(EXPIRED.into()));
}

#[test]
fn an_extension_leaves_files_commands_and_transfers_alone() {
    let (setup, host, vm, guest) = with_files();
    let files = setup.files();
    write(&files.join("in"), "kept", 0o600);
    // The guest of the fake is this machine, except on Windows.
    let there = if cfg!(windows) {
        "/there".to_owned()
    } else {
        guest.path().join("there").to_str().unwrap().to_owned()
    };
    let args = json!({"vm_id": vm, "host_path": "in", "guest_path": there});
    call(&host, tools::COPY_IN, &args).unwrap();
    let record = setup.state().join("vms").join(&vm).join("record.json");
    let before = fs::read(&record).unwrap();

    let args = json!({"vm_id": vm, "script": "slow", "wait_seconds": 0});
    let run_id = call(&host, tools::RUN, &args).unwrap()["run_id"].clone();
    extend(&host, &vm, 7200).unwrap();
    let args = json!({"vm_id": vm, "run_id": run_id, "wait_seconds": 30});
    let done = call(&host, tools::RUN_STATUS, &args).unwrap();
    assert_eq!(
        (&done["status"], &done["stdout"]["text"]),
        (&json!("exited"), &json!("before\nafter\n"))
    );
    let args = json!({"vm_id": vm, "host_path": "out", "guest_path": there});
    call(&host, tools::COPY_OUT, &args).unwrap();
    assert_eq!(fs::read(files.join("out")).unwrap(), b"kept");
    assert_eq!(fs::read(&record).unwrap(), before);

    let (other, asked) = (host.clone(), vm.clone());
    let transfer = std::thread::spawn(move || {
        let args = json!({"vm_id": asked, "host_path": "new/x", "guest_path": "/hang"});
        call(&other, tools::COPY_OUT, &args)
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while !names(&files).contains(&"new".to_owned()) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(extend(&host, &vm, 14_400).unwrap()["state"], "running");
    assert!(!transfer.is_finished());
    // Nor does the longer lease keep the VM from being deleted.
    call(&host, tools::DELETE, &json!({"vm_id": vm})).unwrap();
    assert!(transfer.join().unwrap().is_err());
    assert!(names(&setup.state().join("vms")).is_empty());
}

#[test]
fn an_extension_that_races_with_the_end_never_undoes_it() {
    type End = fn(&Host, Id);
    let delete: End = |host, id| host.delete(id).unwrap();
    let expire: End = |host, _| host.edit_lease(|lease| lease.monotonic = Instant::now());
    for (end, reason) in [(delete, "deleted on request"), (expire, EXPIRED)] {
        let (setup, host, vm) = running_host();
        let extenders: Vec<_> = (0..4)
            .map(|first| {
                let (host, vm) = (host.clone(), vm.clone());
                std::thread::spawn(move || {
                    let started = Instant::now();
                    let mut longest = 0;
                    // Each thread asks for other totals, some of them too short.
                    let totals = (3601 + first..14_400).step_by(4);
                    for seconds in totals.chain(std::iter::repeat(14_400)) {
                        assert!(started.elapsed() < Duration::from_secs(20));
                        match extend(&host, &vm, seconds) {
                            Ok(status) => {
                                let total = status["lifetime_seconds"].as_u64().unwrap();
                                assert_eq!(total, u64::from(seconds));
                                assert!(total >= longest && expires_in(&status) <= total);
                                longest = total;
                            }
                            Err(refused) if refused.contains("cannot be shortened") => {}
                            Err(_) => break,
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    // Once it is over, it stays over.
                    extend(&host, &vm, 14_400).is_err()
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(100));
        end(&host, parse_id(&vm).unwrap());
        for extender in extenders {
            assert!(extender.join().unwrap());
        }
        assert_eq!(ended(&host).state, State::Removed(reason.into()));
        assert!(names(&setup.state().join("vms")).is_empty());
    }
}

#[test]
fn a_vm_that_starts_can_be_extended_and_its_successor_starts_afresh() {
    let (_setup, host) = fake_host();
    let create = || call(&host, tools::CREATE, &json!({"lifetime_seconds": 60})).unwrap();
    let first = create();
    let vm = first["vm_id"].as_str().unwrap();
    assert_eq!(
        (&first["state"], expires_in(&first) <= 60),
        (&json!("starting"), true)
    );
    let extended = extend(&host, vm, 600).unwrap();
    assert_eq!(extended["lifetime_seconds"], 600);
    // Its QEMU ends by itself, whatever is left of the lease.
    assert!(matches!(ended(&host).state, State::Removed(_)));
    assert!(extend(&host, vm, 1200).is_err());
    assert_eq!(create()["lifetime_seconds"], 60);
    assert_eq!(
        extend(&host, vm, 1200).unwrap_err(),
        "no such simple-mode VM"
    );
    host.shutdown().unwrap();
}
