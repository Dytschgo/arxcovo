//! ADR 0101 D2-2 production custody and deadline enforcement. Live at
//! `d2-2`, through the agreed resolver and the `arx-lookup` service.
//!
//! Custody holds the protected `/etc/passwd` and `/etc/group` pair through
//! the fixed no-follow walk of `service::native::owner_handles`, rereads
//! every retained pair (held, named, fresh and last-name) to real EOF and
//! re-measures the enrolled pins at every observation.
//!
//! Deadlines. Native transport bounds every socket wait. Only libc NSS and
//! file reads can block. `arx-lookup` is disposable: its [`Watchdog`] kills
//! the process if any blocking call outlives the armed cutoff. It is armed
//! for the whole startup (enrollment, manager connection, bind) and, from
//! each connection's first own-custody read, for that whole connection:
//! custody, manager, peer, qualification and reply work alike, tightened to
//! the request's own deadline once decoded. It is disarmed before the
//! readiness signal and after every connection, served or refused, so the
//! idle accept wait never expires. `arxd` is never killed: one check runs
//! on a [`Bounded`] worker and the caller stops waiting at the cutoff,
//! refusing further checks until that worker ends.
#![forbid(unsafe_code)]

use super::super::owner_local::{MAX_GROUP_BYTES, MAX_PASSWD_BYTES};
use super::enrollment_production::{Disk, Enrolled, Measured, now};
use super::{FileId, Files, Missing, Ns, Observation, Role, Sample, Step, View};
use crate::service::{
    layout::Error,
    native::owner_handles::{Database, Handles, Object, Origin},
};
use std::{
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

/// Re-measure the epoch, policy and launch pins for the held bytes.
pub(super) trait Measure {
    fn measure(&mut self, passwd: &[u8], group: &[u8], until: Ns) -> Observation<Measured>;
    /// After the exchange: every enrolled input is still the same object.
    fn recheck(&mut self, until: Ns) -> Observation<()>;
}

impl<D: Disk> Measure for Enrolled<D> {
    fn measure(&mut self, passwd: &[u8], group: &[u8], until: Ns) -> Observation<Measured> {
        Enrolled::measure(self, passwd, group, until)
    }
    fn recheck(&mut self, until: Ns) -> Observation<()> {
        Enrolled::recheck(self, until)
    }
}

/// External enforcement of a tightened cutoff. `()` is the `arxd` side,
/// whose caller already stops waiting at the cutoff ([`Bounded`]).
pub(super) trait Cutoff {
    fn tighten(&mut self, until: Ns) -> Observation<()>;
    /// A new connection begins: nothing from the last one stays armed, and
    /// every blocking call of this one is bounded by `until`.
    fn begin(&mut self, _until: Ns) -> Observation<()> {
        Ok(())
    }
}

impl Cutoff for () {
    fn tighten(&mut self, _: Ns) -> Observation<()> {
        Ok(())
    }
}

fn leaf_ids(objects: [Object; 4]) -> [FileId; 2] {
    [objects[2], objects[3]].map(|o| FileId {
        dev: o.dev,
        ino: o.ino,
    })
}

#[derive(PartialEq, Eq)]
struct Bytes {
    passwd: Vec<u8>,
    group: Vec<u8>,
}

fn read_pair(
    pair: &Handles<impl Origin>,
    check: &mut impl FnMut() -> Result<(), Error>,
) -> Result<Bytes, Error> {
    check()?;
    pair.verify()?;
    let passwd = pair.read(Database::Passwd, MAX_PASSWD_BYTES, check)?;
    let group = pair.read(Database::Group, MAX_GROUP_BYTES, check)?;
    pair.verify()?;
    check()?;
    Ok(Bytes { passwd, group })
}

/// Owned account bytes and identities held once, for the enrollment.
pub(super) struct Held {
    pub(super) ids: [FileId; 2],
    pub(super) passwd: Vec<u8>,
    pub(super) group: Vec<u8>,
}

impl Held {
    pub(super) fn files(&self) -> Files<'_> {
        Files {
            held: self.ids,
            named: self.ids,
            passwd: &self.passwd,
            group: &self.group,
        }
    }
}

fn cutoff(until: Ns) -> impl FnMut() -> Result<(), Error> {
    move || match now() {
        Ok(n) if n < until => Ok(()),
        _ => Err(Error::Identity),
    }
}

/// Open and read the pair once, then reopen both names and require the
/// same objects and bytes.
pub(super) fn hold<O: Origin>(origin: O, until: Ns) -> Observation<Held> {
    let mut check = cutoff(until);
    let held = Handles::open(origin, &mut check).map_err(|_| Missing)?;
    let bytes = read_pair(&held, &mut check).map_err(|_| Missing)?;
    let named = held.reopen(&mut check).map_err(|_| Missing)?;
    if read_pair(&named, &mut check).map_err(|_| Missing)? != bytes {
        return Err(Missing);
    }
    Ok(Held {
        ids: leaf_ids(held.objects()),
        passwd: bytes.passwd,
        group: bytes.group,
    })
}

struct Local<O> {
    held: Handles<O>,
    original: Bytes,
    fresh: Option<Handles<O>>,
    last: Option<Handles<O>>,
    named: Handles<O>,
}

impl<O: Origin> Local<O> {
    fn acquire(origin: O, check: &mut impl FnMut() -> Result<(), Error>) -> Result<Self, Error> {
        let held = Handles::open(origin, check)?;
        let original = read_pair(&held, check)?;
        let named = held.reopen(check)?;
        Ok(Self {
            held,
            original,
            fresh: None,
            last: None,
            named,
        })
    }

    fn files(&self) -> Files<'_> {
        Files {
            held: leaf_ids(self.held.objects()),
            named: leaf_ids(self.named.objects()),
            passwd: &self.original.passwd,
            group: &self.original.group,
        }
    }

    // Every observation independently opens both names. Reread all retained
    // pairs to real EOF. Never rotate out the Reopen or LastNames pair.
    fn refresh(
        &mut self,
        step: Option<Step>,
        check: &mut impl FnMut() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let current = self.held.reopen(check)?;
        for pair in [&self.held, &self.named, &current]
            .into_iter()
            .chain(&self.fresh)
            .chain(&self.last)
        {
            if read_pair(pair, check)? != self.original {
                return Err(Error::Identity);
            }
        }
        let after = self.held.reopen(check)?;
        for pair in [&self.held, &self.named, &current, &after]
            .into_iter()
            .chain(&self.fresh)
            .chain(&self.last)
        {
            check()?;
            pair.verify()?;
        }
        match step {
            Some(Step::Reopen) => self.fresh = Some(current),
            Some(Step::LastNames) => self.last = Some(current),
            _ => {}
        }
        self.named = after;
        check()
    }
}

fn after(step: Step) -> Option<Step> {
    match step {
        Step::Acquire => Some(Step::InitialNames),
        Step::InitialNames => Some(Step::Reopen),
        Step::Reopen => Some(Step::HeldBytes),
        Step::HeldBytes => Some(Step::FreshBytes),
        Step::FreshBytes => Some(Step::LastNames),
        Step::LastNames => Some(Step::LastHeld),
        Step::LastHeld => Some(Step::LastFresh),
        Step::LastFresh => None,
    }
}

/// The production [`super::Custody`]. `arxd` builds one per owner check;
/// `arx-lookup` holds one for the life of the process, so a changed account
/// file stops it.
pub(super) struct ProductionCustody<'v, O, M, W> {
    role: Role,
    expected: View<'v>,
    local: Local<O>,
    measure: M,
    cutoff: W,
    limit: Option<Ns>,
    next: Option<Step>,
}

impl<'v, O: Origin, M: Measure, W: Cutoff> ProductionCustody<'v, O, M, W> {
    /// Acquire the held pair and require it to be the enrolled view.
    pub(super) fn new(
        origin: O,
        role: Role,
        expected: View<'v>,
        (measure, cutoff): (M, W),
        until: Ns,
    ) -> Observation<Self> {
        let local = Local::acquire(origin, &mut self::cutoff(until)).map_err(|_| Missing)?;
        if local.files() != expected.files {
            return Err(Missing);
        }
        Ok(Self {
            role,
            expected,
            local,
            measure,
            cutoff,
            limit: None,
            next: Some(Step::Acquire),
        })
    }

    /// The candidate walked all eight custody steps in order.
    pub(super) fn finished(&self) -> bool {
        self.role == Role::Candidate && self.next.is_none()
    }

    /// The enrolled inputs are unchanged after the exchange.
    pub(super) fn recheck(&mut self, until: Ns) -> Observation<()> {
        self.measure.recheck(self.bound(until)?)
    }

    fn bound(&self, until: Ns) -> Observation<Ns> {
        let until = self.limit.map_or(until, |limit| limit.min(until));
        if now()? < until {
            Ok(until)
        } else {
            Err(Missing)
        }
    }

    fn view(&mut self, step: Option<Step>, until: Ns) -> Observation<View<'_>> {
        let until = self.bound(until)?;
        self.local
            .refresh(step, &mut cutoff(until))
            .map_err(|_| Missing)?;
        if self.local.files() != self.expected.files {
            return Err(Missing);
        }
        let Bytes { passwd, group } = &self.local.original;
        let measured = self.measure.measure(passwd, group, until)?;
        Ok(View {
            epoch: measured.epoch,
            files: self.local.files(),
            policy: measured.policy,
            candidate_launch: measured.candidate_launch,
            service_launch: measured.service_launch,
        })
    }
}

impl<H, O: Origin, M: Measure, W: Cutoff> super::Custody<H> for ProductionCustody<'_, O, M, W> {
    fn limit(&mut self, until: Ns) -> Observation<()> {
        if self.limit.is_some_and(|limit| until > limit) {
            return Err(Missing);
        }
        self.limit = Some(until);
        self.cutoff.tighten(until)?;
        self.bound(until).map(|_| ())
    }

    // Protected and complete only once this step's whole walk succeeded.
    fn sample(&mut self, step: Step, until: Ns) -> Observation<Sample<'_>> {
        if self.role != Role::Candidate || self.next != Some(step) {
            return Err(Missing);
        }
        // Advance only once this step's whole walk succeeded, so a failed
        // last step never reads as a finished walk.
        self.view(Some(step), until)?;
        self.next = after(step);
        Ok(Sample {
            files: self.local.files(),
            protected: true,
            complete: true,
        })
    }

    fn observe(&mut self, original: Option<&H>, until: Ns) -> Observation<View<'_>> {
        // The service's own pre-connection view starts a new connection,
        // armed before its first blocking read.
        if self.role == Role::Service && original.is_none() {
            self.limit = None;
            self.cutoff.begin(until)?;
        }
        self.view(None, until)
    }
}

/// What the watchdog does when an armed cutoff passes.
pub(super) type Expire = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct Armed {
    // The armed absolute cutoff, if a blocking call may be running.
    until: Option<Ns>,
    // The connection's tightest cutoff so far (`Custody::limit`).
    ceiling: Option<Ns>,
    stop: bool,
}

impl Armed {
    // Never loosen: a later cutoff than the current one refuses.
    fn tighten(slot: &mut Option<Ns>, until: Ns) -> Observation<()> {
        if slot.is_some_and(|old| until > old) {
            return Err(Missing);
        }
        *slot = Some(until);
        Ok(())
    }
}

/// `arx-lookup` side. One thread waits for the armed absolute cutoff. If a
/// blocking call is still running at the cutoff it runs `expire` (in
/// production: `SIGKILL` of this process). [`Watch::begin`] opens a
/// bracket, [`Watch::disarm`] ends it.
pub(super) struct Watchdog {
    shared: Arc<(Mutex<Armed>, Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// A cloneable handle onto the one watchdog, held by the startup, custody,
/// each request's qualification and the process host.
#[derive(Clone)]
pub(super) struct Watch(Arc<(Mutex<Armed>, Condvar)>);

fn wait(shared: &(Mutex<Armed>, Condvar), expire: Expire) {
    let (lock, signal) = shared;
    let Ok(mut armed) = lock.lock() else {
        return expire();
    };
    loop {
        if armed.stop {
            return;
        }
        let Some(until) = armed.until else {
            armed = match signal.wait(armed) {
                Ok(guard) => guard,
                Err(_) => return expire(),
            };
            continue;
        };
        let Ok(current) = now() else {
            return expire();
        };
        if current >= until {
            drop(armed);
            return expire();
        }
        armed = match signal.wait_timeout(armed, Duration::from_nanos(until - current)) {
            Ok((guard, _)) => guard,
            Err(_) => return expire(),
        };
    }
}

impl Watchdog {
    pub(super) fn spawn(expire: Expire) -> Observation<Self> {
        let shared = Arc::new((Mutex::new(Armed::default()), Condvar::new()));
        let thread = std::thread::Builder::new()
            .name("arx-lookup-watchdog".into())
            .spawn({
                let shared = Arc::clone(&shared);
                move || wait(&shared, expire)
            })
            .map_err(|_| Missing)?;
        Ok(Self {
            shared,
            thread: Some(thread),
        })
    }

    /// The production expiry: kill this disposable process outright.
    pub(super) fn kill_self() -> Expire {
        Box::new(|| {
            let _ = rustix::process::kill_process(
                rustix::process::getpid(),
                rustix::process::Signal::KILL,
            );
            std::process::abort();
        })
    }

    pub(super) fn watch(&self) -> Watch {
        Watch(Arc::clone(&self.shared))
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        if let Ok(mut armed) = self.shared.0.lock() {
            armed.stop = true;
        }
        self.shared.1.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Watch {
    fn update(&self, change: impl FnOnce(&mut Armed) -> Observation<()>) -> Observation<()> {
        let mut armed = self.0.0.lock().map_err(|_| Missing)?;
        change(&mut armed)?;
        drop(armed);
        self.0.1.notify_all();
        Ok(())
    }

    /// Open a bracket armed at `until`, dropping whatever an earlier bracket
    /// left behind.
    pub(super) fn begin(&self, until: Ns) -> Observation<()> {
        self.update(|armed| {
            armed.until = Some(until);
            armed.ceiling = None;
            Ok(())
        })
    }

    /// Arm (or tighten) with an absolute cutoff, already tightened by any
    /// custody limit of this bracket. Never loosens an armed cutoff.
    pub(super) fn arm(&self, until: Ns) -> Observation<()> {
        self.update(|armed| {
            let until = armed.ceiling.map_or(until, |ceiling| ceiling.min(until));
            Armed::tighten(&mut armed.until, until)
        })
    }

    /// End the bracket: nothing stays armed for the idle accept wait.
    pub(super) fn disarm(&self) {
        let _ = self.update(|armed| {
            armed.until = None;
            armed.ceiling = None;
            Ok(())
        });
    }

    pub(super) fn armed(&self) -> Option<Ns> {
        self.0.0.lock().ok().and_then(|armed| armed.until)
    }
}

// A limit only tightens. It arms nothing by itself; inside a connection
// bracket it also tightens the armed cutoff. The host disarms after every
// connection, so nothing armed is left for the idle wait.
impl Cutoff for Watch {
    fn tighten(&mut self, until: Ns) -> Observation<()> {
        self.update(|armed| {
            Armed::tighten(&mut armed.ceiling, until)?;
            if armed.until.is_some() {
                Armed::tighten(&mut armed.until, until)?;
            }
            Ok(())
        })
    }
    fn begin(&mut self, until: Ns) -> Observation<()> {
        Watch::begin(self, until)
    }
}

/// Disarms the watchdog when dropped, on every return path of a bracket.
pub(super) struct Bracket<'w>(pub(super) &'w Watch);

impl Drop for Bracket<'_> {
    fn drop(&mut self) {
        self.0.disarm();
    }
}

/// Why a bounded check gave no result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Unbounded {
    /// An earlier check's worker is still running.
    Busy,
    /// The cutoff passed. Any late result is dropped.
    Expired,
    /// The worker could not start or ended without a result.
    Failed,
}

/// `arxd` side. At most one owner check runs at a time, on its own worker.
/// The caller waits until the absolute cutoff and then stops waiting; the
/// worker may stay stuck, but no further check starts until it ends.
#[derive(Clone, Default)]
pub(super) struct Bounded {
    busy: Arc<AtomicBool>,
}

struct Release(Arc<AtomicBool>);
impl Drop for Release {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl Bounded {
    pub(super) fn busy(&self) -> bool {
        self.busy.load(Ordering::SeqCst)
    }

    /// Run `work` with the absolute cutoff `now + budget`.
    pub(super) fn run<T: Send + 'static>(
        &self,
        budget: Duration,
        work: impl FnOnce(Ns) -> T + Send + 'static,
    ) -> Result<T, Unbounded> {
        if self
            .busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(Unbounded::Busy);
        }
        let release = Release(Arc::clone(&self.busy));
        let nanos = u64::try_from(budget.as_nanos()).map_err(|_| Unbounded::Failed)?;
        let until = now()
            .ok()
            .and_then(|n| n.checked_add(nanos))
            .ok_or(Unbounded::Failed)?;
        let (send, receive) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("arxd-owner-check".into())
            .spawn(move || {
                // Free the slot once the work ends and before its result can
                // wake the caller, so an immediate next check never sees a
                // stale busy slot. A worker that outlives its cutoff keeps
                // the slot until it ends; one that panics frees it on unwind.
                let result = work(until);
                drop(release);
                let _ = send.send(result);
            })
            .map_err(|_| Unbounded::Failed)?;
        let remaining = now()
            .ok()
            .and_then(|n| until.checked_sub(n))
            .ok_or(Unbounded::Expired)?;
        let result = match receive.recv_timeout(Duration::from_nanos(remaining)) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => return Err(Unbounded::Expired),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(Unbounded::Failed),
        };
        // A result that arrives at or after the cutoff is late.
        match now() {
            Ok(n) if n < until => Ok(result),
            _ => Err(Unbounded::Expired),
        }
    }
}

#[cfg(test)]
#[path = "custody_production_tests.rs"]
pub(super) mod tests;
