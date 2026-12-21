//! The `#[cfg(test)]` launch seam: an eligible activation keeps P8 (never E8) on its main
//! TID, arms its monitor before the first clone, builds the slot before the clone and
//! serves it instead of joining. A perf denial closes the slot before the clone.
use super::*;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
struct Seam {
    main: Pid,
    deny_monitor: bool,
    fail_slot: bool,
    /// How long the P0 eligibility probe takes.
    probe: std::time::Duration,
    events: Arc<Mutex<(Vec<String>, Option<Pid>)>>,
    written: Arc<Mutex<Vec<(Pid, CapabilitySets)>>>,
}

impl Seam {
    fn new(deny_monitor: bool) -> Self {
        Self {
            main: gettid(),
            deny_monitor,
            fail_slot: false,
            probe: std::time::Duration::ZERO,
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
    fn sets(&self, tid: Pid) -> CapabilitySets {
        let written = self.written.lock().unwrap();
        written
            .iter()
            .rev()
            .find(|(by, _)| *by == tid)
            .map_or(live_standard(SERVICE_MASK).sets, |(_, sets)| *sets)
    }
}

impl Entry for Seam {
    type MainPin = ();
    const BOUND: u64 = SERVICE_MASK;

    fn prepare_service(&self) -> Result<(), ExitCode> {
        Ok(())
    }
    fn pin_main(&self) -> Result<(Pid, ())> {
        Ok((self.main, ()))
    }
    fn profile(&self) -> Result<LiveProfile> {
        Ok(LiveProfile::with_sets(
            live_standard(SERVICE_MASK),
            self.sets(gettid()),
        ))
    }
    fn set(&self, expected: CapabilitySets) -> Result<()> {
        self.record(&format!(
            "set E{:x} P{:x}",
            expected.effective.bits(),
            expected.permitted.bits()
        ));
        self.written.lock().unwrap().push((gettid(), expected));
        Ok(())
    }
    fn install_seccomp(&self) -> Result<()> {
        self.record("seccomp");
        Ok(())
    }
    fn roster(&self) -> Result<Vec<Pid>> {
        let mut roster = vec![self.main];
        roster.extend(self.events.lock().unwrap().1);
        roster.sort_unstable_by_key(|tid| tid.as_raw_pid());
        Ok(roster)
    }
    fn status(&self, tid: Pid) -> Result<String> {
        let sets = self.sets(tid);
        if self.fail_slot && tid == self.main && !sets.permitted.contains(CapabilitySet::SETPCAP) {
            self.record("closed status");
        }
        Ok(CLOSED_STATUS
            .replace(
                "CapPrm:\t00000000000000c1",
                &format!("CapPrm:\t{:016x}", sets.permitted.bits()),
            )
            .replace(
                "CapEff:\t0000000000000041",
                &format!("CapEff:\t{:016x}", sets.effective.bits()),
            ))
    }
    fn enter(&self, rights: Rights, _: Verified) -> ExitCode {
        assert_eq!(rights, Rights::Standard);
        self.record("enter");
        ExitCode::Clean
    }
    fn launch_eligible(&self) -> bool {
        std::thread::sleep(self.probe);
        true
    }
    fn arm_main_monitor(&self) -> bool {
        self.record("arm");
        !self.deny_monitor
    }
    fn launch_slot(&self, main: Pid, _: Verified) -> Result<LaunchSlot> {
        self.record("slot");
        assert_eq!(self.roster()?, [main], "the slot exists before any clone");
        ensure!(!self.fail_slot, "synthetic slot failure");
        let (done, ended) = sync_channel(1);
        let me = self.clone();
        Ok(LaunchSlot {
            serve: Box::new(move || {
                let code = ended.recv().unwrap_or(ExitCode::Layout);
                // The slot closes before the loop returns: P8 goes on the main TID.
                let mut sets = me.sets(me.main);
                sets.permitted.remove(CapabilitySet::SETPCAP);
                me.set(sets).unwrap();
                me.record("served");
                code
            }),
            finish: Box::new(move |code| done.send(code).unwrap()),
        })
    }
}

#[test]
fn an_eligible_main_keeps_p8_never_e8_and_serves_the_slot_instead_of_joining() {
    let entry = Seam::new(false);
    assert_eq!(
        handoff(SERVICE_MASK, verified(), entry.clone()).unwrap(),
        ExitCode::Clean
    );
    assert_eq!(
        entry.events(),
        [
            // E8 cleared, P8 kept, before the filter and the clone.
            "main:set Ec1 P1c1",
            "main:seccomp",
            "main:arm",
            "main:slot",
            // The first ordinary thread drops its own inherited P8.
            "worker:set Ec1 Pc1",
            "worker:enter",
            "main:set Ec1 Pc1",
            "main:served",
        ]
    );
}

#[test]
fn a_probe_that_uses_the_whole_handoff_budget_does_not_expire_the_handoff() {
    // The probe alone outlasts the ordinary five-second handoff deadline.
    let mut entry = Seam::new(false);
    entry.probe = TIMEOUT + std::time::Duration::from_millis(100);
    assert_eq!(
        handoff(SERVICE_MASK, verified(), entry.clone()).unwrap(),
        ExitCode::Clean
    );
    assert_eq!(
        entry.events().last().map(String::as_str),
        Some("main:served")
    );
}

#[test]
fn a_perf_denial_strips_p8_before_the_clone_and_builds_no_slot() {
    let entry = Seam::new(true);
    assert_eq!(
        handoff(SERVICE_MASK, verified(), entry.clone()).unwrap(),
        ExitCode::Clean
    );
    assert_eq!(
        entry.events(),
        [
            "main:set Ec1 P1c1",
            "main:seccomp",
            "main:arm",
            "main:set Ec1 Pc1",
            "worker:set Ec1 Pc1",
            "worker:enter",
        ]
    );
}

#[test]
fn a_failed_launch_slot_proves_closed_before_ordinary_entry() {
    let mut entry = Seam::new(false);
    entry.fail_slot = true;
    assert_eq!(
        handoff(SERVICE_MASK, verified(), entry.clone()).unwrap(),
        ExitCode::Clean
    );
    assert_eq!(
        entry.events(),
        [
            "main:set Ec1 P1c1",
            "main:seccomp",
            "main:arm",
            "main:slot",
            "main:set Ec1 Pc1",
            "main:closed status",
            "worker:set Ec1 Pc1",
            "main:closed status",
            "worker:enter",
        ]
    );
}

#[test]
fn a_test_process_without_private_activation_has_no_production_slot() {
    assert!(!Kernel.launch_eligible());
    #[cfg(all(
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    assert_eq!(require_actor_launch(), Err(LaunchClosed));
}

#[test]
fn only_the_eligible_main_status_may_show_p8_and_never_e8() {
    let p8 = CLOSED_STATUS.replace("CapPrm:\t00000000000000c1", "CapPrm:\t00000000000001c1");
    assert!(!supervisor_status(&p8));
    assert!(eligible_main_status(&p8));
    assert!(eligible_main_status(CLOSED_STATUS));
    let e8 = p8.replace("CapEff:\t0000000000000041", "CapEff:\t0000000000000141");
    assert!(!eligible_main_status(&e8));
    let wider = p8.replace("CapBnd:\t00000000000001c1", "CapBnd:\t00000000000003c1");
    assert!(!eligible_main_status(&wider));
    assert!(!main_status(&p8, SERVICE_MASK, false));
    assert!(main_status(&p8, SERVICE_MASK, true));
}
