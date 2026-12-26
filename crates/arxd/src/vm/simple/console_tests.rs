//! What `simple_vm_console` shows of a VM that starts or runs, and that it shows
//! nothing of QEMU itself, of another VM or of one that is ending.
use super::{
    Caps,
    host::{Host, State},
    scratch::parse_id,
    tests::{
        BOOTING, DIAGNOSTIC, ENDING, HOLD, MONITOR, SERIAL_END, Setup, call, ended, fake_host,
        plenty, running, running_host, with_fake_qemu,
    },
    tools,
};
use serde_json::{Value, json};
use std::{
    fs,
    sync::Arc,
    time::{Duration, Instant},
};

const SOON: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_millis(10);

fn console(host: &Arc<Host>, vm: &str) -> Result<Value, String> {
    call(host, tools::CONSOLE, &json!({"vm_id": vm}))
}

fn text(reply: &Value) -> &str {
    reply["text"].as_str().unwrap()
}

/// The first reply that has `wanted` in it.
fn shows(host: &Arc<Host>, vm: &str, wanted: &str) -> Value {
    let deadline = Instant::now() + SOON;
    loop {
        let reply = console(host, vm).unwrap();
        if text(&reply).contains(wanted) {
            return reply;
        }
        assert!(Instant::now() < deadline, "{reply}");
        std::thread::sleep(TICK);
    }
}

/// [`BOOTING`] as a reply has it.
fn booting() -> String {
    BOOTING.replace('\x1b', "\u{fffd}").replace("\r\n", "\n")
}

fn script(vm: &str, script: &str, wait: u64) -> Value {
    json!({"vm_id": vm, "script": script, "timeout_seconds": 1800, "wait_seconds": wait})
}

#[test]
fn a_boot_can_be_watched_before_the_agent_answers() {
    let setup = Setup::new();
    with_fake_qemu(&setup);
    let hold = setup.root.path().join(HOLD);
    fs::write(&hold, "").unwrap();
    let host = Host::take(&setup.state(), setup.settings(), |_| Ok(plenty())).unwrap();
    let vm = hex::encode(host.create(Caps::DEFAULT, None).unwrap().id);

    let early = shows(&host, &vm, &booting());
    assert_eq!(
        (&early["vm_id"], &early["state"], &early["truncated"]),
        (&json!(vm), &json!("starting"), &json!(false))
    );
    // QEMU had written its own message before that, to its stderr.
    assert!(!text(&early).contains(DIAGNOSTIC.trim()), "{early}");
    // Looking at it neither hurries the VM nor shows up in its status.
    let status = call(&host, tools::STATUS, &json!({})).unwrap();
    assert_eq!(status["state"], "starting");
    assert!(status.get("console").is_none(), "{status}");

    fs::remove_file(&hold).unwrap();
    assert_eq!(host.status(SOON).unwrap().state, State::Running);
    let later = shows(&host, &vm, &booting());
    assert_eq!(later["state"], "running");
    assert!(!text(&later).contains(DIAGNOSTIC.trim()), "{later}");
    host.shutdown().unwrap();
    assert_eq!(
        console(&host, &vm).unwrap_err(),
        "the VM is not running (removed)"
    );
}

#[test]
fn there_is_no_text_until_the_machine_is_there() {
    // Its QEMU never attaches the ports.
    let (_setup, host) = fake_host();
    let vm = hex::encode(host.create(Caps::DEFAULT, None).unwrap().id);
    assert_eq!(
        console(&host, &vm).unwrap(),
        json!({"vm_id": vm, "state": "starting", "text": "", "truncated": false})
    );
    assert!(matches!(ended(&host).state, State::Removed(_)));
    assert_eq!(
        console(&host, &vm).unwrap_err(),
        "the VM is not running (removed)"
    );
}

#[test]
fn only_the_present_vm_is_shown_and_only_by_its_exact_id() {
    let (_setup, host, first) = running_host();
    for bad in [
        json!({}),
        json!({"vm_id": null}),
        json!({"vm_id": 1}),
        json!({"vm_id": ""}),
        json!({"vm_id": "../state"}),
        json!({"vm_id": &first[1..]}),
        json!({"vm_id": format!("{first} ")}),
        json!({"vm_id": "AB".repeat(16)}),
        json!({"vm_id": "ab".repeat(16)}),
        json!({"vm_id": first, "wait_seconds": 1}),
        json!({"vm_id": first, "stderr": true}),
    ] {
        assert!(call(&host, tools::CONSOLE, &bad).is_err(), "{bad}");
    }
    call(&host, tools::RUN, &script(&first, "serial", 60)).unwrap();
    shows(&host, &first, SERIAL_END);
    host.delete(parse_id(&first).unwrap()).unwrap();
    assert_eq!(
        console(&host, &first).unwrap_err(),
        "the VM is not running (removed)"
    );

    let second = hex::encode(host.create(Caps::DEFAULT, None).unwrap().id);
    assert_eq!(
        console(&host, &first).unwrap_err(),
        "no such simple-mode VM"
    );
    let shown = shows(&host, &second, &booting());
    assert!(!text(&shown).contains(SERIAL_END), "{shown}");
    host.shutdown().unwrap();
}

#[test]
fn the_worst_text_is_made_harmless_and_fits_one_reply() {
    let (_setup, host, vm) = running_host();
    let done = call(&host, tools::RUN, &script(&vm, "serial", 60)).unwrap();
    // The console is not one of the script's streams.
    assert_eq!(done["stdout"]["text"], "");
    let shown = shows(&host, &vm, SERIAL_END);
    let text = text(&shown);
    assert!(text.ends_with(SERIAL_END));
    assert_eq!(shown["truncated"], true);
    assert!(
        text.chars()
            .all(|c| matches!(c, '\n' | '\t') || !c.is_control())
    );
    // As the transport encodes it: JSON in a JSON text block.
    let frame = json!(shown.to_string()).to_string();
    assert!(
        text.len() > 1024 && frame.len() < crate::local::RESPONSE_LIMIT / 2,
        "{} {}",
        text.len(),
        frame.len()
    );
    host.shutdown().unwrap();
}

#[test]
fn a_command_and_readers_of_the_console_do_not_disturb_each_other() {
    let (_setup, host, vm) = running_host();
    let started = call(&host, tools::RUN, &script(&vm, "slow", 0)).unwrap();
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let (host, vm) = (host.clone(), vm.clone());
            std::thread::spawn(move || {
                for _ in 0..50 {
                    let reply = console(&host, &vm).unwrap();
                    assert_eq!(reply["state"], "running");
                    // The script's output has its own port.
                    assert!(!text(&reply).contains("before"), "{reply}");
                }
            })
        })
        .collect();
    let args = json!({"vm_id": vm, "run_id": started["run_id"], "wait_seconds": 60});
    let done = call(&host, tools::RUN_STATUS, &args).unwrap();
    for reader in readers {
        reader.join().unwrap();
    }
    assert_eq!(
        (&done["status"], &done["exit_code"], &done["stdout"]["text"]),
        (&json!("exited"), &json!(7), &json!("before\nafter\n"))
    );

    // One that never ends by itself holds no reader back.
    let hanging = call(&host, tools::RUN, &script(&vm, "hang", 0)).unwrap();
    shows(&host, &vm, &booting());
    let args = json!({"vm_id": vm, "run_id": hanging["run_id"]});
    let status = call(&host, tools::RUN_STATUS, &args).unwrap();
    assert_eq!(status["status"], "running");
    host.shutdown().unwrap();
}

#[test]
fn a_transfer_does_not_hold_the_console_back() {
    let (setup, host, vm) = running(Setup::new().with_transfer());
    let (other, asked) = (host.clone(), vm.clone());
    let transfer = std::thread::spawn(move || {
        let args = json!({"vm_id": asked, "host_path": "new/x", "guest_path": "/hang"});
        call(&other, tools::COPY_OUT, &args)
    });
    let deadline = Instant::now() + SOON;
    while !setup.files().join("new").exists() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(TICK);
    }
    assert_eq!(shows(&host, &vm, &booting())["state"], "running");
    assert!(!transfer.is_finished());
    host.shutdown().unwrap();
    assert!(transfer.join().unwrap().is_err());
}

#[test]
fn readers_that_race_with_the_end_never_see_a_finished_vm() {
    let (_setup, host, vm) = running_host();
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let (host, vm) = (host.clone(), vm.clone());
            std::thread::spawn(move || {
                let deadline = Instant::now() + SOON;
                while let Ok(reply) = console(&host, &vm) {
                    assert_eq!(reply["state"], "running");
                    assert!(Instant::now() < deadline);
                }
                // Once it is over, it stays over.
                (0..50).all(|_| console(&host, &vm).is_err())
            })
        })
        .collect();
    std::thread::sleep(Duration::from_millis(100));
    host.delete(parse_id(&vm).unwrap()).unwrap();
    for reader in readers {
        assert!(reader.join().unwrap());
    }
}

/// Agent failure saves a boot log for later inspection. The monitor can start
/// writing as soon as the Windows power button is pressed.
#[cfg(windows)]
#[test]
fn a_saved_failure_log_ends_before_the_monitor_takes_over() {
    let mut setup = Setup::new();
    setup.value["simple_vm_mode"]["static_vm"] = json!({"name": "apps", "disk_gib": 20});
    with_fake_qemu(&setup);
    let host = Host::take(&setup.state(), setup.settings(), |_| Ok(plenty())).unwrap();
    host.static_start().unwrap();
    let status = host.static_status(SOON).unwrap().status;
    assert_eq!(status.state, State::Running);
    let vm = hex::encode(status.id);
    shows(&host, &vm, &booting());
    let hold = setup.root.path().join(HOLD);
    fs::write(&hold, "").unwrap();
    assert!(call(&host, tools::RUN, &script(&vm, "lost", 60)).is_err());
    let deadline = Instant::now() + SOON;
    while !setup.root.path().join(ENDING).exists() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(TICK);
    }
    assert!(console(&host, &vm).is_err());
    fs::remove_file(&hold).unwrap();
    let status = host.static_status(SOON).unwrap().status;
    assert!(matches!(status.state, State::Stopped(_)));
    let saved = status.log.unwrap();
    assert!(saved.contains(&booting()));
    assert!(!saved.contains(MONITOR.trim()));
    assert!(!saved.contains(DIAGNOSTIC.trim()));
    host.shutdown().unwrap();
}

/// On Windows, QEMU's monitor writes to the same stdout as the guest once the
/// static VM is told to shut down.
#[test]
fn the_static_vm_shows_neither_the_monitor_nor_an_earlier_run() {
    let mut setup = Setup::new();
    setup.value["simple_vm_mode"]["static_vm"] = json!({"name": "apps", "disk_gib": 20});
    with_fake_qemu(&setup);
    let beside = |name: &str| setup.root.path().join(name);
    let host = Host::take(&setup.state(), setup.settings(), |_| Ok(plenty())).unwrap();
    let state = |wait| host.static_status(wait).unwrap().status.state;
    let vm = hex::encode(host.static_status(Duration::ZERO).unwrap().status.id);
    let stopped = "the VM is not running (stopped)";
    assert_eq!(console(&host, &vm).unwrap_err(), stopped);

    host.static_start().unwrap();
    assert_eq!(state(SOON), State::Running);
    call(&host, tools::RUN, &script(&vm, "serial", 60)).unwrap();
    shows(&host, &vm, SERIAL_END);

    // The machine stays for a while after its monitor has written.
    fs::write(beside(HOLD), "").unwrap();
    let other = host.clone();
    let stop = std::thread::spawn(move || other.static_stop());
    let deadline = Instant::now() + SOON;
    while !beside(ENDING).exists() {
        if let Ok(reply) = console(&host, &vm) {
            assert!(!text(&reply).contains(MONITOR.trim()), "{reply}");
        }
        assert!(Instant::now() < deadline);
    }
    for _ in 0..20 {
        assert_eq!(
            console(&host, &vm).unwrap_err(),
            "the VM is not running (stopping)"
        );
        std::thread::sleep(TICK);
    }
    assert_eq!(state(Duration::ZERO), State::Stopping);
    fs::remove_file(beside(HOLD)).unwrap();
    stop.join().unwrap().unwrap();
    assert_eq!(console(&host, &vm).unwrap_err(), stopped);

    // The same ID, but a new machine with a console of its own.
    fs::write(beside(HOLD), "").unwrap();
    host.static_start().unwrap();
    let again = shows(&host, &vm, &booting());
    assert_eq!(again["state"], "starting");
    for old in [SERIAL_END, MONITOR.trim(), DIAGNOSTIC.trim()] {
        assert!(!text(&again).contains(old), "{again}");
    }
    fs::remove_file(beside(HOLD)).unwrap();
    assert_eq!(state(SOON), State::Running);
    host.shutdown().unwrap();
    assert_eq!(console(&host, &vm).unwrap_err(), stopped);
}
