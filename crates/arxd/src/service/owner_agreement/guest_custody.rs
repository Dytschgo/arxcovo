//! Standalone proof guest only, child of account_exchange.
//! No selectable paths, peer claims, dispatch hooks or evidence defaults.
#![forbid(unsafe_code)]

use super::*;
#[path = "guest_diagnostic.rs"]
mod diagnostic;
use crate::service::{
    layout::Error,
    native::owner_handles::{Database, FixedAccounts, Handles, Object, Origin},
};
pub(super) use diagnostic::Stage;
use owner_local::{MAX_GROUP_BYTES, MAX_PASSWD_BYTES};

/// Independent pins, per boot and local mount namespace. The backing digest
/// binds immutable images, their names and the absence of writable aliases.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Backing {
    pub epoch: Epoch,
    pub policy: Digest,
    pub image: Digest,
    pub objects: [Object; 4],
}

impl Backing {
    // Check enrollment before creating a listening socket, as well as at
    // the direct resolver constructor used by the custody tests.
    fn validate(&self, pins: &Pins<'_>) -> Checked<()> {
        let v = pins.view;
        if !pins.valid()
            || self.epoch != v.epoch
            || self.policy != v.policy
            || self.image == [0; 32]
            || leaf_ids(self.objects) != v.files.held
            || self
                .objects
                .iter()
                .any(|o| o.dev == 0 || o.ino == 0 || o.mount == 0)
        {
            return Err(Stop::Enrollment);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Launches {
    pub epoch: Epoch,
    pub candidate: Digest,
    pub service: Digest,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub role: Role,
    pub epoch: Epoch,
    pub launch: Digest,
    pub policy: Digest,
    pub pidfs: FileId,
    pub invocation: Id,
}

/// Active through the whole call, including blocked syscalls. A timestamp
/// poll alone does not implement this contract. Loss must refuse.
pub trait Watch: Clock {
    fn tighten(&mut self, until: Ns) -> Observation<()>;
}

/// Only the trusted guest can implement this. No facts from the request,
/// reply or local sampler may be used as independent measurements.
pub trait Evidence<H> {
    type Deadline: Watch;
    type Pin;
    /// Enforce the absolute monotonic cutoff externally until guard drop.
    fn enforce(&mut self, role: Role, until: Ns) -> Observation<Self::Deadline>;
    /// Measure immutable backing, account and policy view in this role.
    fn backing(&mut self, role: Role, until: Ns) -> Observation<Backing>;
    /// Revalidate both enrolled image/dependency closures and launch state.
    fn launches(&mut self, until: Ns) -> Observation<Launches>;
    /// Retain the original socket peer and continuity monitor. Never reopen by PID.
    fn pin(&mut self, original: &H, until: Ns) -> Observation<Self::Pin>;
    /// Require live main-task identity, unchanged exec, invocation and same
    /// qualified view. Match any supplied original to the retained pin.
    fn peer(&mut self, pin: &Self::Pin, original: Option<&H>, until: Ns) -> Observation<Peer>;
}

struct Budget<W> {
    watch: W,
    until: Ns,
    last: Ns,
}

impl<W: Watch> Budget<W> {
    fn tick(&mut self) -> Observation<()> {
        let now = Stage::Monitor.check(self.watch.now())?;
        if now < self.last || now >= self.until {
            return Stage::Monitor.check(Err(Missing));
        }
        self.last = now;
        Ok(())
    }

    fn limit(&mut self, until: Ns) -> Observation<()> {
        if until > self.until {
            return Err(Missing);
        }
        if until < self.until {
            self.until = until;
            Stage::Monitor.check(self.watch.tighten(until))?;
        }
        self.tick()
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

struct Local<O> {
    held: Handles<O>,
    original: Bytes,
    fresh: Option<Handles<O>>,
    last: Option<Handles<O>>,
    named: Handles<O>,
}

impl<O: Origin> Local<O> {
    fn acquire(
        origin: O,
        backing: Backing,
        check: &mut impl FnMut() -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let held = Handles::open(origin, check)?;
        if held.objects() != backing.objects {
            return Err(Error::Identity);
        }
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

    // Every observation, including the service path with zero sample calls,
    // independently opens both names. Reread all retained pairs to real EOF.
    // Never rotate out the Reopen or LastNames pair on a later step.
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

struct Active<W, P, O> {
    budget: Budget<W>,
    local: Option<Local<O>>,
    peer: Option<(P, Peer)>,
    next: Option<Step>,
}

struct Guest<'a, H, E: Evidence<H>, O> {
    origin: O,
    role: Role,
    expected: View<'a>,
    backing: Backing,
    evidence: E,
    active: Option<Active<E::Deadline, E::Pin, O>>,
    handle: std::marker::PhantomData<fn(&H)>,
}

impl<H, E: Evidence<H>, O: Origin> Guest<'_, H, E, O> {
    fn start(&mut self, until: Ns) -> Observation<()> {
        if self.active.is_some() {
            return Err(Missing);
        }
        let watch = Stage::Monitor.check(self.evidence.enforce(self.role, until))?;
        let mut budget = Budget {
            watch,
            until,
            last: 0,
        };
        budget.tick()?;
        self.active = Some(Active {
            budget,
            local: None,
            peer: None,
            next: Some(Step::Acquire),
        });
        Ok(())
    }

    fn attest(
        &mut self,
        active: &mut Active<E::Deadline, E::Pin, O>,
        original: Option<&H>,
    ) -> Observation<(Backing, Launches)> {
        let b = &mut active.budget;
        let v = self.expected;
        b.tick()?;
        let backing = self.evidence.backing(self.role, b.until)?;
        if backing != self.backing {
            return Err(Missing);
        }
        b.tick()?;
        let launches = self.evidence.launches(b.until)?;
        if launches.epoch != v.epoch
            || launches.candidate != v.candidate_launch
            || launches.service != v.service_launch
        {
            return Err(Missing);
        }
        b.tick()?;
        if let Some(h) = original
            && active.peer.is_none()
        {
            let pin = Stage::Peer.check(self.evidence.pin(h, b.until))?;
            b.tick()?;
            let first = Stage::Peer.check(self.evidence.peer(&pin, Some(h), b.until))?;
            active.peer = Some((pin, first));
            b.tick()?;
        }
        if let Some((pin, first)) = &active.peer {
            let peer = Stage::Peer.check(self.evidence.peer(pin, original, b.until))?;
            let (role, launch) = match self.role {
                Role::Candidate => (Role::Service, v.service_launch),
                Role::Service => (Role::Candidate, v.candidate_launch),
            };
            if peer != *first
                || peer.role != role
                || peer.launch != launch
                || peer.epoch != v.epoch
                || peer.policy != v.policy
                || !peer.pidfs.valid()
                || peer.invocation == [0; 16]
            {
                return Stage::Peer.check(Err(Missing));
            }
        }
        b.tick()?;
        Ok((backing, launches))
    }

    fn measure(
        &mut self,
        step: Option<Step>,
        original: Option<&H>,
        until: Ns,
    ) -> Observation<View<'_>> {
        // An error drops the entire operation, never a partial refresh.
        let mut active = self.active.take().ok_or(Missing)?;
        active.budget.limit(until)?;
        if let Some(s) = step {
            if self.role != Role::Candidate || active.next != Some(s) {
                return Err(Missing);
            }
            active.next = match s {
                Step::Acquire => Some(Step::InitialNames),
                Step::InitialNames => Some(Step::Reopen),
                Step::Reopen => Some(Step::HeldBytes),
                Step::HeldBytes => Some(Step::FreshBytes),
                Step::FreshBytes => Some(Step::LastNames),
                Step::LastNames => Some(Step::LastHeld),
                Step::LastHeld => Some(Step::LastFresh),
                Step::LastFresh => None,
            };
            if matches!(s, Step::Acquire | Step::InitialNames) != active.peer.is_none() {
                return Err(Missing);
            }
        } else if original.is_none() && active.peer.is_some() {
            return Err(Missing);
        }
        self.attest(&mut active, original)?;
        let mut check = || active.budget.tick().map_err(|_| Error::Identity);
        if active.local.is_none() {
            active.local = Some(
                Local::acquire(self.origin.clone(), self.backing, &mut check)
                    .map_err(|_| Missing)?,
            );
        }
        let local = active.local.as_mut().ok_or(Missing)?;
        local.refresh(step, &mut check).map_err(|_| Missing)?;
        if local.files() != self.expected.files {
            return Err(Missing);
        }
        let (backing, launches) = self.attest(&mut active, original)?;
        let live = self.active.insert(active);
        let files = live.local.as_ref().ok_or(Missing)?.files();
        // The three digests and epoch were measured on both sides of I/O.
        Ok(View {
            files,
            epoch: backing.epoch,
            policy: backing.policy,
            candidate_launch: launches.candidate,
            service_launch: launches.service,
        })
    }
}

impl<H, E: Evidence<H>, O: Origin> Custody<H> for Guest<'_, H, E, O> {
    fn limit(&mut self, until: Ns) -> Observation<()> {
        self.active.as_mut().ok_or(Missing)?.budget.limit(until)
    }

    fn sample(&mut self, step: Step, until: Ns) -> Observation<Sample<'_>> {
        let files = self.measure(Some(step), None, until)?.files;
        Ok(Sample {
            files,
            protected: true,
            complete: true,
        })
    }
    fn observe(&mut self, original: Option<&H>, until: Ns) -> Observation<View<'_>> {
        self.measure(None, original, until)
    }
}

// Keep the exchange and replay ledger for the boot, the files for one call.
// This wrapper is the only guest entry. Runtime itself stays private here.
type Engine<'a, K, M, E, T, O> = Runtime<'a, K, M, Guest<'a, <K as Kernel>::Pidfd, E, O>, T>;
pub struct Resolver<'a, K: Kernel, M, E: Evidence<K::Pidfd>, T, O = FixedAccounts> {
    runtime: Engine<'a, K, M, E, T, O>,
}

impl<'a, K: Kernel, M: Manager<K::Pidfd>, E: Evidence<K::Pidfd>, T: Clock>
    Resolver<'a, K, M, E, T>
{
    pub fn fresh_boot(
        role: Role,
        pins: Pins<'a>,
        backing: Backing,
        kernel: K,
        manager: M,
        evidence: E,
        clock: T,
    ) -> Checked<Self> {
        Self::with_origin(
            role,
            pins,
            backing,
            (kernel, manager, evidence, clock),
            FixedAccounts,
        )
    }
}

impl<'a, K: Kernel, M: Manager<K::Pidfd>, E: Evidence<K::Pidfd>, T: Clock, O: Origin>
    Resolver<'a, K, M, E, T, O>
{
    fn with_origin(
        role: Role,
        pins: Pins<'a>,
        backing: Backing,
        (kernel, manager, evidence, clock): (K, M, E, T),
        origin: O,
    ) -> Checked<Self> {
        backing.validate(&pins)?;
        let v = pins.view;
        let custody = Guest {
            origin,
            role,
            expected: v,
            backing,
            evidence,
            active: None,
            handle: std::marker::PhantomData,
        };
        Ok(Self {
            runtime: Runtime::fresh_boot(role, pins, kernel, manager, custody, clock)?,
        })
    }

    fn run<R>(
        &mut self,
        until: Ns,
        call: impl FnOnce(&mut Engine<'a, K, M, E, T, O>) -> Checked<R>,
    ) -> Checked<R> {
        self.runtime.custody.start(until)?;
        // Explicit socket identity and manager mismatches may also come
        // from the exchange itself, outside the evidence adapter.
        let result = match call(&mut self.runtime) {
            refusal @ Err(Stop::Peer | Stop::Manager) => Stage::Peer.check(refusal),
            other @ (Ok(_) | Err(Stop::Compare(Refusal::Disagreement))) => other,
            failure => {
                let _ = diagnostic::refusal();
                failure
            }
        };
        let Some(mut active) = self.runtime.custody.active.take() else {
            return Err(Stop::Missing);
        };
        active.budget.tick()?;
        if (result.is_ok() || matches!(&result, Err(Stop::Compare(_))))
            && (active.peer.is_none()
                || active.local.is_none()
                || (self.runtime.role == Role::Candidate && active.next.is_some()))
        {
            return Err(Stop::Custody);
        }
        result
    }
}

impl<K: Kernel, M: Manager<K::Pidfd>, E: Evidence<K::Pidfd>, T: Clock> Resolver<'_, K, M, E, T> {
    pub fn client<Q: Qualification>(
        &mut self,
        site: Site<'_>,
        until: Ns,
        qualify: impl FnOnce(Call<'_>) -> Observation<Q>,
    ) -> Checked<Agreement> {
        self.run(until, |rt| rt.client(site, until, qualify))
    }

    pub fn serve<Q: Qualification>(
        &mut self,
        horizon: Ns,
        qualify: impl FnOnce(Call<'_>) -> Observation<Q>,
    ) -> Checked<()> {
        self.run(horizon, |rt| rt.serve(horizon, qualify))
    }
}
#[path = "guest_deadline.rs"]
pub mod deadline;
#[path = "guest_exec_guard.rs"]
pub mod exec_guard;
#[path = "guest_live.rs"]
pub mod live;
#[path = "owner_paths.rs"]
pub mod owner_paths;
#[path = "guest_roles.rs"]
pub mod roles;
#[path = "guest_sync.rs"]
pub mod sync;
#[path = "guest_view.rs"]
pub mod view;
#[path = "guest_witness.rs"]
pub mod witness;

#[cfg(test)]
#[path = "guest_custody_tests.rs"]
mod tests;
