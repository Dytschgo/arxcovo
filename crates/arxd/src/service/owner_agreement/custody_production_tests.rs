use super::super::Custody;
use super::super::Epoch;
use super::super::enrollment_production::tests::{GROUP, PASSWD};
use super::*;
use crate::service::native::owner_handles::AccountFixture;
use std::{cell::Cell, rc::Rc, sync::atomic::AtomicUsize, time::Instant};

const MEASURED: Measured = Measured {
    epoch: Epoch {
        boot: [1; 16],
        release: [2; 32],
    },
    policy: [3; 32],
    candidate_launch: [4; 32],
    service_launch: [5; 32],
};

#[derive(Clone, Default)]
struct Probe {
    fail: Rc<Cell<bool>>,
    measured: Rc<Cell<usize>>,
    rechecked: Rc<Cell<usize>>,
}

impl Measure for Probe {
    fn measure(&mut self, passwd: &[u8], group: &[u8], _: Ns) -> Observation<Measured> {
        assert_eq!((passwd, group), (PASSWD, GROUP));
        self.measured.set(self.measured.get() + 1);
        if self.fail.get() {
            Err(Missing)
        } else {
            Ok(MEASURED)
        }
    }
    fn recheck(&mut self, _: Ns) -> Observation<()> {
        self.rechecked.set(self.rechecked.get() + 1);
        if self.fail.get() {
            Err(Missing)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Default)]
struct Recorder(Rc<std::cell::RefCell<Vec<Option<Ns>>>>);
impl Cutoff for Recorder {
    fn tighten(&mut self, until: Ns) -> Observation<()> {
        self.0.borrow_mut().push(Some(until));
        Ok(())
    }
    fn clear(&mut self) {
        self.0.borrow_mut().push(None);
    }
}

const FAR: Ns = u64::MAX;

fn far() -> Ns {
    now().unwrap() + 60_000_000_000
}

type Rig<'v> = ProductionCustody<'v, AccountFixture, Probe, Recorder>;

fn rig<'v>(fixture: &AccountFixture, role: Role, held: &'v Held, probe: &Probe) -> Rig<'v> {
    let view = View {
        epoch: MEASURED.epoch,
        files: held.files(),
        policy: MEASURED.policy,
        candidate_launch: MEASURED.candidate_launch,
        service_launch: MEASURED.service_launch,
    };
    ProductionCustody::new(
        fixture.clone(),
        role,
        view,
        (probe.clone(), Recorder::default()),
        far(),
    )
    .unwrap()
}

fn sample(rig: &mut Rig<'_>, step: Step) -> Observation<()> {
    let sample = Custody::<()>::sample(rig, step, FAR)?;
    assert!(sample.protected && sample.complete);
    assert_eq!((sample.files.passwd, sample.files.group), (PASSWD, GROUP));
    Ok(())
}

const STEPS: [Step; 8] = [
    Step::Acquire,
    Step::InitialNames,
    Step::Reopen,
    Step::HeldBytes,
    Step::FreshBytes,
    Step::LastNames,
    Step::LastHeld,
    Step::LastFresh,
];

#[test]
fn held_accounts_are_read_once_and_reopened_by_name() {
    let fixture = AccountFixture::new(PASSWD, GROUP);
    let held = hold(fixture.clone(), far()).unwrap();
    assert_eq!(
        (held.passwd.as_slice(), held.group.as_slice()),
        (PASSWD, GROUP)
    );
    let files = held.files();
    assert!(files.held == files.named && files.held[0] != files.held[1]);
    assert!(hold(fixture.clone(), 0).is_err());
    fixture.replace(Database::Group, b"other:x:5:\n");
    let again = hold(fixture, far()).unwrap();
    assert!(again.ids != held.ids);
}

#[test]
fn the_candidate_walks_all_eight_steps_in_order() {
    let fixture = AccountFixture::new(PASSWD, GROUP);
    let held = hold(fixture.clone(), far()).unwrap();
    let probe = Probe::default();
    let mut rig = rig(&fixture, Role::Candidate, &held, &probe);
    let view = Custody::<()>::observe(&mut rig, None, FAR).unwrap();
    assert!(view.epoch == MEASURED.epoch && view.policy == MEASURED.policy);
    assert!(view.files == held.files());
    for (index, step) in STEPS.into_iter().enumerate() {
        assert!(!rig.finished());
        // Any other step out of order refuses and never advances.
        if let Some(skip) = STEPS.get(index + 1) {
            assert!(Custody::<()>::sample(&mut rig, *skip, FAR).is_err());
        }
        sample(&mut rig, step).unwrap();
    }
    assert!(rig.finished());
    assert!(Custody::<()>::sample(&mut rig, Step::Acquire, FAR).is_err());
    assert!(rig.recheck(FAR).is_ok());
    assert_eq!(probe.rechecked.get(), 1);
    // Every view and sample re-measured the pins.
    assert_eq!(probe.measured.get(), 9);
}

#[test]
fn an_out_of_order_step_refuses_without_advancing() {
    let fixture = AccountFixture::new(PASSWD, GROUP);
    let held = hold(fixture.clone(), far()).unwrap();
    let mut rig = rig(&fixture, Role::Candidate, &held, &Probe::default());
    sample(&mut rig, Step::Acquire).unwrap();
    assert!(Custody::<()>::sample(&mut rig, Step::Reopen, FAR).is_err());
    // The walk can still only continue in order.
    sample(&mut rig, Step::InitialNames).unwrap();
}

#[test]
fn the_service_never_samples() {
    let fixture = AccountFixture::new(PASSWD, GROUP);
    let held = hold(fixture.clone(), far()).unwrap();
    let mut rig = rig(&fixture, Role::Service, &held, &Probe::default());
    assert!(Custody::<()>::sample(&mut rig, Step::Acquire, FAR).is_err());
    assert!(Custody::<()>::observe(&mut rig, Some(&()), FAR).is_ok());
    assert!(!rig.finished());
}

#[test]
fn changed_account_files_or_pins_refuse() {
    let fixture = AccountFixture::new(PASSWD, GROUP);
    let held = hold(fixture.clone(), far()).unwrap();
    let probe = Probe::default();
    let mut good = rig(&fixture, Role::Service, &held, &probe);
    assert!(Custody::<()>::observe(&mut good, None, FAR).is_ok());
    probe.fail.set(true);
    assert!(Custody::<()>::observe(&mut good, None, FAR).is_err());
    assert!(good.recheck(FAR).is_err());
    probe.fail.set(false);

    // Same bytes under a new inode: the held pair no longer matches its name.
    fixture.replace(Database::Passwd, PASSWD);
    assert!(Custody::<()>::observe(&mut good, None, FAR).is_err());
    assert!(Custody::<()>::observe(&mut good, Some(&()), FAR).is_err());
}

#[test]
fn a_view_other_than_the_enrolled_one_never_starts() {
    let fixture = AccountFixture::new(PASSWD, GROUP);
    let held = hold(fixture.clone(), far()).unwrap();
    fixture.replace(Database::Passwd, b"other:x:1000:1000::/:/bin/sh\n");
    let view = View {
        epoch: MEASURED.epoch,
        files: held.files(),
        policy: MEASURED.policy,
        candidate_launch: MEASURED.candidate_launch,
        service_launch: MEASURED.service_launch,
    };
    let started = ProductionCustody::new(
        fixture,
        Role::Candidate,
        view,
        (Probe::default(), Recorder::default()),
        far(),
    );
    assert!(started.is_err());
}

#[test]
fn limits_only_tighten_and_a_new_service_connection_clears_them() {
    let fixture = AccountFixture::new(PASSWD, GROUP);
    let held = hold(fixture.clone(), far()).unwrap();
    let mut rig = rig(&fixture, Role::Service, &held, &Probe::default());
    let cutoff = rig.cutoff.clone();
    let first = far();
    Custody::<()>::limit(&mut rig, first).unwrap();
    assert!(Custody::<()>::limit(&mut rig, first + 1).is_err());
    Custody::<()>::limit(&mut rig, first - 1).unwrap();
    // The tightened cutoff bounds every later observation.
    assert!(Custody::<()>::observe(&mut rig, Some(&()), FAR).is_ok());
    assert!(Custody::<()>::limit(&mut rig, 1).is_err());
    // A new connection (the service's own pre-connection view) resets.
    Custody::<()>::observe(&mut rig, None, FAR).unwrap();
    Custody::<()>::limit(&mut rig, first).unwrap();
    assert_eq!(
        *cutoff.0.borrow(),
        [Some(first), Some(first - 1), Some(1), None, Some(first)]
    );
    // An expired cutoff refuses the walk itself.
    assert!(Custody::<()>::observe(&mut rig, Some(&()), 1).is_err());
}

fn flagged() -> (Arc<AtomicUsize>, Expire) {
    let fired = Arc::new(AtomicUsize::new(0));
    let flag = Arc::clone(&fired);
    (
        fired,
        Box::new(move || {
            flag.fetch_add(1, Ordering::SeqCst);
        }),
    )
}

fn after_ms(ms: u64) -> Ns {
    now().unwrap() + ms * 1_000_000
}

fn settle(fired: &AtomicUsize, ms: u64) -> usize {
    let end = Instant::now() + Duration::from_millis(ms);
    while Instant::now() < end && fired.load(Ordering::SeqCst) == 0 {
        std::thread::sleep(Duration::from_millis(5));
    }
    fired.load(Ordering::SeqCst)
}

#[test]
fn the_watchdog_expires_a_blocked_call_past_its_cutoff() {
    let (fired, expire) = flagged();
    let dog = Watchdog::spawn(expire).unwrap();
    let watch = dog.watch();
    let armed = watch.arm(after_ms(30)).unwrap();
    assert_eq!(settle(&fired, 2_000), 1);
    drop(armed);
    drop(dog);
}

#[test]
fn disarm_on_return_ends_the_bracket() {
    let (fired, expire) = flagged();
    let dog = Watchdog::spawn(expire).unwrap();
    let watch = dog.watch();
    {
        let _armed = watch.arm(after_ms(80)).unwrap();
        assert!(watch.armed().is_some());
    }
    assert!(watch.armed().is_none());
    assert_eq!(settle(&fired, 250), 0);
    drop(dog);
}

#[test]
fn a_custody_limit_tightens_but_never_arms() {
    let (fired, expire) = flagged();
    let dog = Watchdog::spawn(expire).unwrap();
    let mut watch = dog.watch();
    let soon = after_ms(40);
    // A limit before any lookup arms nothing: the idle wait never expires.
    Cutoff::tighten(&mut watch, soon).unwrap();
    assert!(watch.armed().is_none());
    assert!(Cutoff::tighten(&mut watch, soon + 1).is_err());
    // A request armed later is held to the earlier limit.
    let armed = watch.arm(after_ms(60_000)).unwrap();
    assert_eq!(watch.armed(), Some(soon));
    assert_eq!(settle(&fired, 2_000), 1);
    drop(armed);
    // A new connection clears both.
    Cutoff::clear(&mut watch);
    assert!(watch.armed().is_none());
    let armed = watch.arm(after_ms(60_000)).unwrap();
    assert!(watch.armed().is_some_and(|until| until > soon));
    assert!(watch.arm(FAR).is_err());
    drop(armed);
    drop(dog);
}

#[test]
fn the_bounded_worker_returns_in_time_results() {
    let bounded = Bounded::default();
    let result = bounded.run(Duration::from_secs(5), |until| {
        assert!(until > now().unwrap());
        7
    });
    assert_eq!(result, Ok(7));
    assert!(!bounded.busy());
}

#[test]
fn a_stuck_worker_times_out_and_refuses_overlapping_checks_until_it_ends() {
    let bounded = Bounded::default();
    let (release, wait) = mpsc::channel::<()>();
    let started = Instant::now();
    let late = bounded.run(Duration::from_millis(50), move |_| {
        let _ = wait.recv();
        1
    });
    assert_eq!(late, Err(Unbounded::Expired));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(bounded.busy());
    // At most one stuck worker: no further check starts.
    let ran = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&ran);
    let refused = bounded.run(Duration::from_secs(1), move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        2
    });
    assert_eq!(refused, Err(Unbounded::Busy));
    assert_eq!(ran.load(Ordering::SeqCst), 0);
    // Once the stuck worker ends, its late result is dropped and a new
    // check runs.
    release.send(()).unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    while bounded.busy() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!bounded.busy());
    assert_eq!(bounded.run(Duration::from_secs(5), |_| 3), Ok(3));
}

#[test]
fn a_failed_worker_frees_the_slot() {
    let bounded = Bounded::default();
    let result: Result<(), _> = bounded.run(Duration::from_secs(5), |_| panic!("worker"));
    assert_eq!(result, Err(Unbounded::Failed));
    let end = Instant::now() + Duration::from_secs(5);
    while bounded.busy() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!bounded.busy());
    let zero = bounded.run(Duration::ZERO, |_| 1);
    assert!(zero.is_err());
}
