#![forbid(unsafe_code)]

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

const SERVICE_STATUS: &str = concat!(
    "Gid:\t0\t0\t0\t0\n",
    "Uid:\t0\t0\t0\t0\n",
    "NoNewPrivs:\t1\n",
    "CapInh:\t0000000000000000\n",
    "CapPrm:\t0000000000000000\n",
    "CapEff:\t0000000000000000\n",
    "CapBnd:\t00000000000001c1\n",
    "CapAmb:\t0000000000000000\n",
);

#[test]
fn service_bounding_set_matches_packaging_without_weakening_other_roles() {
    let packaging = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/linux/50-arxcovo-standard-rights.conf"
    ));
    assert!(
        packaging
            .lines()
            .any(|line| line == "CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_CHOWN CAP_SETPCAP")
    );
    assert!(service_status(SERVICE_STATUS));
    assert!(supervisor_status(State::Closed, 101, 101, SERVICE_STATUS));
    assert!(!super::super::super::confined_status(SERVICE_STATUS));
    assert!(super::super::super::confined_status(
        &SERVICE_STATUS.replace("00000000000001c1", "0000000000000000")
    ));
    let process = crate::service::application::tests::private_temp();
    let thread = process.path().join("task/101");
    std::fs::create_dir_all(&thread).unwrap();
    let process_fd = File::open(process.path()).unwrap();
    let status_file = thread.join("status");
    let inspect = |status: &str| {
        std::fs::write(&status_file, status).unwrap();
        require_threads(process_fd.as_fd(), None, |_, status| service_status(status))
    };
    assert!(inspect(SERVICE_STATUS).is_ok());
    assert!(
        inspect(
            &SERVICE_STATUS
                .replace("CapEff:\t0000000000000000", "CapEff:\t0000000000000001")
                .replace("CapPrm:\t0000000000000000", "CapPrm:\t00000000000000c1")
        )
        .is_ok()
    );
    for change in [
        SERVICE_STATUS.replace("CapInh:\t0000000000000000", "CapInh:\t0000000000000001"),
        SERVICE_STATUS.replace("CapAmb:\t0000000000000000", "CapAmb:\t0000000000000040"),
        SERVICE_STATUS.replace("CapBnd:\t00000000000001c1", "CapBnd:\t00000000000000c0"),
        SERVICE_STATUS.replace("CapBnd:\t00000000000001c1", "CapBnd:\t0000000000000000"),
    ] {
        assert!(inspect(&change).is_err());
    }
    for (field, mask) in [
        ("CapInh", "0000000000000000"),
        ("CapPrm", "0000000000000000"),
        ("CapEff", "0000000000000000"),
        ("CapBnd", "00000000000001c1"),
        ("CapAmb", "0000000000000000"),
    ] {
        let original = format!("{field}:\t{mask}\n");
        let elevated = format!("{field}:\t00000000002000c1\n");
        assert!(
            inspect(&SERVICE_STATUS.replace(&original, &elevated)).is_err(),
            "{field}"
        );
        assert!(
            !service_status(&SERVICE_STATUS.replace(&original, "")),
            "{field}"
        );
    }
    assert!(!service_status(
        &SERVICE_STATUS.replace("00000000000001c1", "00000000000000c3")
    ));
    assert!(!service_status(
        &SERVICE_STATUS.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")
    ));
}

#[test]
fn every_nonroot_role_requires_zero_caps_and_its_exact_credentials() {
    let process = crate::service::application::tests::private_temp();
    let status = SERVICE_STATUS
        .replace("Gid:\t0\t0\t0\t0\n", "")
        .replace("00000000000001c1", "0000000000000000")
        .replace("Uid:\t0\t0\t0\t0", "Uid:\t1000\t1000\t1000\t1000");
    for (role, grant) in [
        (TrimRole::Actor, None),
        (TrimRole::Guest, None),
        (TrimRole::WriterHelper, Some(1002)),
        (TrimRole::QuotaObserver, Some(1002)),
    ] {
        let subject = TrimSubject {
            binding: ("/unit".into(), [1; 16], 1, (1, 2)),
            role,
            process: File::open(process.path()).unwrap().into(),
            uid: 1000,
            gid: 1001,
            claim_group: grant,
        };
        let group = if grant.is_some() { "1002" } else { "" };
        let status = format!("{status}Gid:\t1001\t1001\t1001\t1001\nGroups:\t{group}\n");
        assert!(subject.accepts(&status));
        assert!(!subject.accepts(&status.replace("Uid:\t1000", "Uid:\t1003")));
        assert!(!subject.accepts(&status.replace("Gid:\t1001", "Gid:\t1003")));
        assert!(!subject.accepts(&status.replace(&format!("Groups:\t{group}"), "Groups:\t1003")));
        for cap in ["CapEff", "CapPrm", "CapInh", "CapAmb", "CapBnd"] {
            let changed = status.replace(
                &format!("{cap}:\t0000000000000000"),
                &format!("{cap}:\t0000000000000001"),
            );
            assert!(!subject.accepts(&changed), "{cap}");
        }
    }
}

#[test]
fn missing_or_changed_live_process_inventory_refuses() {
    assert!(
        TrimSubjects::new(|| Err(UNKNOWN))
            .require_processes::<()>(|_| panic!(
                "missing roster must refuse before inspecting processes"
            ))
            .is_err()
    );

    let root = crate::service::application::tests::private_temp();
    let first = root.path().join("first");
    let second = root.path().join("second");
    std::fs::create_dir(&first).unwrap();
    std::fs::create_dir(&second).unwrap();
    let calls = AtomicUsize::new(0);
    let subjects = TrimSubjects::new(move || {
        let path = if calls.fetch_add(1, Ordering::Relaxed) == 0 {
            &first
        } else {
            &second
        };
        Ok(vec![TrimSubject {
            binding: ("/unit".into(), [1; 16], 1, (1, 2)),
            role: TrimRole::Actor,
            process: File::open(path).unwrap().into(),
            uid: 1000,
            gid: 1001,
            claim_group: None,
        }])
    });
    assert!(subjects.require_processes(|_| Ok(())).is_err());
}

#[test]
fn missing_empty_and_changed_task_rosters_refuse() {
    let process = crate::service::application::tests::private_temp();
    let process_fd = File::open(process.path()).unwrap();
    assert!(require_threads(process_fd.as_fd(), None, |_, status| service_status(status)).is_err());
    let tasks = process.path().join("task");
    std::fs::create_dir(&tasks).unwrap();
    let tasks_fd = File::open(&tasks).unwrap();
    assert!(require_thread_roster(tasks_fd.as_fd(), |_, _| Ok(())).is_err());
    std::fs::create_dir(tasks.join("101")).unwrap();
    assert!(require_thread_roster(tasks_fd.as_fd(), |_, _| Ok(())).is_ok());
    assert!(
        require_thread_roster(tasks_fd.as_fd(), |_, _| {
            std::fs::create_dir(tasks.join("102")).unwrap();
            Ok(())
        })
        .is_err()
    );
}

fn service_status(status: &str) -> bool {
    supervisor_status(State::Closed, 101, 101, status)
}

#[test]
fn setpcap_permitted_only_on_original_eligible_main_never_effective() {
    let permitted =
        SERVICE_STATUS.replace("CapPrm:\t0000000000000000", "CapPrm:\t0000000000000100");
    assert!(supervisor_status(State::Eligible, 101, 101, &permitted));
    assert!(!supervisor_status(State::Eligible, 101, 102, &permitted));
    assert!(!supervisor_status(State::Closed, 101, 101, &permitted));
    assert!(!supervisor_status(
        State::Eligible,
        101,
        101,
        &permitted.replace("CapEff:\t0000000000000000", "CapEff:\t0000000000000100")
    ));
    assert!(!service_status(
        &SERVICE_STATUS.replace("00000000000001c1", "00000000000000c1")
    ));
}

#[test]
fn trim_rechecks_the_slot_around_both_thread_samples() {
    let main = std::process::id();
    let cell = eligibility::Cell::new(main);
    let mut slot = eligibility::Slot::open(&cell, true).unwrap();
    let permitted =
        SERVICE_STATUS.replace("CapPrm:\t0000000000000000", "CapPrm:\t0000000000000100");
    let inspect = |tid| {
        bracket(Some(&cell), |state, pinned| {
            supervisor_status(state, pinned, tid, &permitted)
                .then_some(())
                .ok_or(UNKNOWN)
        })
    };
    inspect(main).unwrap();
    assert!(inspect(main + 1).is_err());
    assert!(
        bracket(Some(&cell), |_, _| {
            slot.begin().unwrap();
            slot.close().unwrap();
            Ok(())
        })
        .is_err()
    );
    assert!(inspect(main).is_err());
}
