//! What the owner's dashboard is told about this mode's VMs, and where.
use super::{
    Caps, config,
    host::{Host, State},
    publish,
    tests::{HOLD, Setup, fake_host, os, plenty, running, with_fake_qemu},
};
use crate::local::vm_status::{self, Kind, Vm, tests::Address};
use serde_json::{Value, json};
use std::{
    fs,
    time::{Duration, Instant},
};

const SOON: Duration = Duration::from_secs(30);

/// Another thread can hold a lock for a moment.
fn overview(host: &Host) -> Vec<Vm> {
    let deadline = Instant::now() + SOON;
    loop {
        if let Some(vms) = host.overview() {
            return vms;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn with_status(address: &Value) -> Setup {
    let mut setup = Setup::new();
    setup.value["simple_vm_mode"]["dashboard_status"] = address.clone();
    setup
}

#[test]
fn the_dashboard_is_told_nothing_unless_configured() {
    assert!(Setup::new().settings().dashboard_status.is_none());
    if config::privileged().unwrap() {
        return;
    }
    let loaded = config::load(&Setup::new().file()).unwrap();
    assert!(loaded.settings.dashboard_status.is_none());
    let address = Address::new();
    let loaded = config::load(&with_status(&json!(address.text)).file()).unwrap();
    assert_eq!(loaded.settings.dashboard_status, Some(address.text));
}

#[test]
fn the_status_endpoint_is_apart_from_every_other_one() {
    if config::privileged().unwrap() {
        return;
    }
    let mut setup = Setup::new();
    let local = setup.value["local"]["address"].clone();
    setup.value["simple_vm_mode"]["dashboard_status"] = local.clone();
    let refused = setup.refused();
    assert!(refused.contains("must not be local.address"), "{refused}");
    let layout = crate::service::layout::Layout::system().unwrap();
    let refused = with_status(&json!(layout.endpoint())).refused();
    assert!(refused.contains("endpoint is reserved"), "{refused}");
    #[cfg(windows)]
    {
        // Windows takes a pipe's name in any case.
        let name = local.as_str().unwrap().strip_prefix(r"\\.\pipe\arxcovo-");
        let shouted = format!(r"\\.\pipe\arxcovo-{}", name.unwrap().to_ascii_uppercase());
        setup.value["simple_vm_mode"]["dashboard_status"] = json!(shouted);
        let refused = setup.refused();
        assert!(refused.contains("must not be local.address"), "{refused}");
        let shouted = os::SERVICE.replace("arxd", "ARXD");
        let refused = with_status(&json!(shouted)).refused();
        assert!(refused.contains("endpoint is reserved"), "{refused}");
    }
    for bad in [
        json!(""),
        json!("127.0.0.1:4444"),
        json!("relative"),
        json!(1),
        json!({"address": "x"}),
    ] {
        with_status(&bad).refused();
    }
    #[cfg(unix)]
    {
        // Neither in a directory of others nor where an agent can write.
        let setup = Setup::new();
        let open = setup.state().with_file_name("open");
        fs::create_dir(&open).unwrap();
        os::share(&open);
        with_status(&json!(open.join("d"))).refused();
        let mut setup = setup.with_transfer();
        setup.value["simple_vm_mode"]["dashboard_status"] = json!(setup.files().join("d"));
        let refused = setup.refused();
        assert!(refused.contains("which arxd uses"), "{refused}");
    }
}

#[test]
fn a_temporary_vm_is_listed_until_it_is_removed() {
    let (setup, host, id) = running(Setup::new());
    let vms = overview(&host);
    assert_eq!(vms.len(), 1);
    let vm = &vms[0];
    let left = vm.expires_in_seconds.unwrap();
    assert!((3500..=3600).contains(&left), "{left}");
    let expected = Vm {
        id: id.clone(),
        kind: Kind::Temporary,
        state: vm_status::State::Running,
        vcpus: 2,
        memory_mib: 2048,
        disk_gib: 20,
        internet: false,
        expires_in_seconds: Some(left),
    };
    assert_eq!(*vm, expected);
    let text = serde_json::to_string(vm).unwrap();
    let root = setup.root.path().file_name().unwrap().to_str().unwrap();
    assert!(!text.contains(root) && !text.contains("booting"), "{text}");

    // A clock that was set back shows no more than there was.
    host.edit_lease(|lease| {
        lease.wall += Duration::from_hours(10);
        lease.monotonic += Duration::from_hours(10);
    });
    assert_eq!(overview(&host)[0].expires_in_seconds, Some(3600));

    host.shutdown().unwrap();
    assert_eq!(overview(&host), []);
}

#[test]
fn a_look_never_waits_for_a_lock() {
    let (_setup, host) = fake_host();
    assert_eq!(overview(&host), []);
    host.create(Caps::DEFAULT, None).unwrap();
    // This holds the VM's lock meanwhile. Waiting for it would hang the test.
    host.edit_lease(|_| assert!(host.overview().is_none()));
    host.shutdown().unwrap();
}

#[test]
fn the_static_vm_is_listed_whether_it_runs_or_not() {
    let mut setup = Setup::new();
    setup.value["simple_vm_mode"]["static_vm"] = json!({
        "name": "secret-name", "vcpus": 3, "memory_mib": 1024, "disk_gib": 21,
        "internet": true,
    });
    with_fake_qemu(&setup);
    let hold = setup.root.path().join(HOLD);
    fs::write(&hold, "").unwrap();
    let host = Host::take(&setup.state(), setup.settings(), |_| Ok(plenty())).unwrap();
    let id = hex::encode(host.static_status(Duration::ZERO).unwrap().status.id);
    let expected = |state| Vm {
        id: id.clone(),
        kind: Kind::Static,
        state,
        vcpus: 3,
        memory_mib: 1024,
        disk_gib: 21,
        internet: true,
        expires_in_seconds: None,
    };
    assert_eq!(overview(&host), [expected(vm_status::State::Stopped)]);
    host.static_start().unwrap();
    assert_eq!(overview(&host), [expected(vm_status::State::Starting)]);
    fs::remove_file(&hold).unwrap();
    assert_eq!(
        host.static_status(SOON).unwrap().status.state,
        State::Running
    );
    assert_eq!(overview(&host), [expected(vm_status::State::Running)]);

    // Beside a throwaway VM, each with its own kind.
    host.create(Caps::DEFAULT, None).unwrap();
    let kinds: Vec<_> = overview(&host).iter().map(|vm| vm.kind).collect();
    assert_eq!(kinds, [Kind::Temporary, Kind::Static]);
    host.shutdown().unwrap();
    let after = overview(&host);
    assert_eq!(after, [expected(vm_status::State::Stopped)]);
    let text = serde_json::to_string(&after).unwrap();
    assert!(!text.contains("secret-name"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_dashboard_reads_the_host_through_its_own_endpoint() {
    let address = Address::new();
    let (_setup, host, id) = tokio::task::spawn_blocking(|| running(Setup::new()))
        .await
        .unwrap();
    let stop = crate::service::Shutdown::default();
    let listener = super::bind(&vm_status::endpoint(&address.text).unwrap()).unwrap();
    let published = tokio::spawn(publish(listener, host.clone(), stop.clone()));
    let vms = vm_status::fetch(&address.text).await.unwrap();
    assert_eq!(
        (vms.len(), &vms[0].id, vms[0].state),
        (1, &id, vm_status::State::Running)
    );

    let ending = host.clone();
    tokio::task::spawn_blocking(move || ending.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(vm_status::fetch(&address.text).await, Some(Vec::new()));
    stop.cancel();
    tokio::time::timeout(SOON, published)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(vm_status::fetch(&address.text).await, None);
}
