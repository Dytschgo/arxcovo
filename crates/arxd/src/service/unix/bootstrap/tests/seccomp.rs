use super::*;
use std::sync::{Arc, Mutex};

/// Records every replaceable kernel step with the thread that made it.
/// A credential write is read back by that thread's later profile reads,
/// as the kernel would, so the P8 drop's readback holds.
#[derive(Clone)]
struct Recorder {
    main: Pid,
    live: LiveProfile,
    refuse_filter: bool,
    events: Arc<Mutex<(Vec<String>, Option<Pid>)>>,
    written: Arc<Mutex<Vec<(Pid, CapabilitySets)>>>,
}

impl Recorder {
    fn new(live: LiveProfile) -> Self {
        Self {
            main: gettid(),
            live,
            refuse_filter: false,
            events: Arc::default(),
            written: Arc::default(),
        }
    }

    fn record(&self, event: &str) {
        let mut seen = self.events.lock().unwrap();
        let tid = gettid();
        let thread = if tid == self.main {
            "main"
        } else {
            assert_eq!(*seen.1.get_or_insert(tid), tid, "a second worker");
            "worker"
        };
        seen.0.push(format!("{thread}:{event}"));
    }

    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().0.clone()
    }
}

impl Entry for Recorder {
    type MainPin = ();
    const BOUND: u64 = SERVICE_MASK;

    fn prepare_service(&self) -> Result<(), ExitCode> {
        Ok(())
    }

    fn pin_main(&self) -> Result<(Pid, ())> {
        Ok((self.main, ()))
    }

    fn profile(&self) -> Result<LiveProfile> {
        self.record("profile");
        let tid = gettid();
        let written = self.written.lock().unwrap();
        Ok(match written.iter().rev().find(|(by, _)| *by == tid) {
            Some((_, sets)) => LiveProfile::with_sets(self.live, *sets),
            None => self.live,
        })
    }

    fn set(&self, expected: CapabilitySets) -> Result<()> {
        self.record("set");
        self.written.lock().unwrap().push((gettid(), expected));
        Ok(())
    }

    fn install_seccomp(&self) -> Result<()> {
        self.record("seccomp");
        ensure!(!self.refuse_filter, "synthetic seccomp refusal");
        Ok(())
    }

    fn roster(&self) -> Result<Vec<Pid>> {
        self.record("roster");
        let mut roster = vec![self.main];
        roster.extend(self.events.lock().unwrap().1);
        roster.sort_unstable_by_key(|tid| tid.as_raw_pid());
        Ok(roster)
    }

    fn status(&self, _: Pid) -> Result<String> {
        self.record("status");
        Ok(CLOSED_STATUS.into())
    }

    fn release(&self, channel: &SyncSender<()>) -> Result<()> {
        self.record("release");
        Ok(channel.send(())?)
    }

    fn enter(&self, rights: Rights, release: Verified) -> ExitCode {
        self.record("enter");
        assert_eq!(release, verified());
        assert_eq!(rights, Rights::Standard);
        ExitCode::Clean
    }
}

#[test]
fn seccomp_is_installed_on_the_single_main_tid_before_the_first_clone() {
    let entry = Recorder::new(live_standard(SERVICE_MASK));
    assert_eq!(
        handoff(SERVICE_MASK, verified(), entry.clone()).unwrap(),
        ExitCode::Clean
    );
    assert_eq!(
        entry.events(),
        [
            // Single-thread roster, the main drop and its readback.
            "main:roster",
            "main:profile",
            "main:set",
            "main:profile",
            // The filter precedes the main status check and the clone.
            "main:seccomp",
            "main:status",
            "worker:profile",
            "worker:set",
            "worker:profile",
            "main:roster",
            "main:status",
            "main:status",
            "main:roster",
            "main:release",
            "worker:enter",
        ]
    );
}

#[test]
fn failed_seccomp_installation_refuses_startup_before_any_thread() {
    let mut entry = Recorder::new(live_standard(SERVICE_MASK));
    entry.refuse_filter = true;
    assert!(handoff(SERVICE_MASK, verified(), entry.clone()).is_err());
    // Nothing follows the refusal: no status read, clone, release or entry.
    assert_eq!(
        entry.events(),
        [
            "main:roster",
            "main:profile",
            "main:set",
            "main:profile",
            "main:seccomp"
        ]
    );
    assert!(entry.events.lock().unwrap().1.is_none());

    // The production dispatch maps the refusal to a failed start.
    let entry = Recorder {
        events: Arc::default(),
        written: Arc::default(),
        ..entry
    };
    assert_eq!(
        run(Rights::Standard, verified(), entry.clone()),
        ExitCode::Layout
    );
    assert_eq!(
        entry.events().last().map(String::as_str),
        Some("main:seccomp")
    );
}

#[test]
fn nonzero_securebits_or_missing_nnp_refuse_before_seccomp_installation() {
    let mut securebits = live_standard(SERVICE_MASK);
    securebits.securebits = 1 << 2;
    let mut no_nnp = live_standard(SERVICE_MASK);
    no_nnp.no_new_privileges = false;
    for live in [securebits, no_nnp] {
        let entry = Recorder::new(live);
        assert!(handoff(SERVICE_MASK, verified(), entry.clone()).is_err());
        assert_eq!(entry.events(), ["main:roster", "main:profile"]);

        let entry = Recorder::new(live);
        assert_eq!(
            run(Rights::Standard, verified(), entry.clone()),
            ExitCode::Layout
        );
        assert!(!entry.events().iter().any(|event| event == "main:seccomp"));
    }
}

#[test]
fn ordinary_bound_without_nnp_never_matches_admin_after_the_bound_rises() {
    let raised = SERVICE_MASK | CapabilitySet::SETPCAP.bits();
    let mut live = live_standard(ORDINARY_MASK);
    live.no_new_privileges = false;
    for inventory in [Rights::Admin, Rights::Standard] {
        // An NNP=0 task bounded at 0xc1 is neither Standard nor Admin, even
        // when the installed standard bound is 0x1c1.
        assert_eq!(
            dispatch_checked(inventory, live, raised, |_| panic!("runtime entered")),
            ExitCode::Layout
        );
    }
    // The installed bound itself never selects Admin either.
    let installed = 0x3c1;
    let mut at_installed = live_standard(installed);
    at_installed.no_new_privileges = false;
    assert_eq!(
        dispatch_checked(Rights::Admin, at_installed, installed, |_| panic!(
            "runtime entered"
        )),
        ExitCode::Layout
    );
    // A full administrator bound still enters Admin.
    let full = (1 << 41) - 1;
    let mut admin = live_standard(full);
    admin.no_new_privileges = false;
    assert_eq!(
        dispatch_checked(Rights::Admin, admin, raised, |rights| {
            assert_eq!(rights, Rights::Admin);
            ExitCode::Clean
        }),
        ExitCode::Clean
    );
}
