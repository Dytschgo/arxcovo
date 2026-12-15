//! The registration generation's shared revocation state and its kernel lock (ADR 0101 A.4,
//! D2-2 C4). **Unverified on real hardware.**
//!
//! The supervisor is the sole issuer of a pair's generation. C2's sealed fixed cell holds one
//! word whose value is the published state, a function of the generation alone:
//!
//! | State | Word |
//! | --- | --- |
//! | `Live` | `generation` |
//! | `Closing` | `!generation` |
//! | `Retired` | `0` |
//!
//! States only advance, always through `Closing`. A torn copy of a changing word decodes to
//! none of them or, at worst, to the later state, and refuses: `Live` and `Closing` differ in
//! every bit, and a mix of `Closing` and `0` bytes never equals a nonzero generation. Decoding
//! alone proves no publication order, so the order comes from the cell's `flock` on separate
//! open file descriptions of the one pinned inode:
//!
//! - The supervisor holds its own lock description. One transition owner (the revocation
//!   mutex) runs every revocation end to end: it publishes `Closing` (a sequentially
//!   consistent store and fence), drains every in-flight local authorization by taking the
//!   serial lock, then takes `LOCK_EX` nonblocking in a bounded loop, which drains every
//!   prior shared section. Only with **both** drains confirmed does it publish `Retired` and
//!   acknowledge. It **keeps** the exclusive lock, so no later shared section can exist. On
//!   timeout it fences the activation and reports no success; `Retired` is published later
//!   only once both drains are confirmed ([`GenerationWriter::settle`]). A concurrent
//!   revoker (the idle watch and retirement) waits for the owner and shares its terminal
//!   outcome, so publication is strictly monotonic.
//! - The actor holds an independent `O_RDONLY` description. An effect section first takes the
//!   in-process owned permit (one holder at a time: `flock` belongs to the open description,
//!   so two threads would share one lock and one unlock would drop it for both), then
//!   `LOCK_SH | LOCK_NB`, then reads the state under the lock and requires `Live`. A section
//!   admitted after the supervisor's first exclusive attempt reads after its `Closing` store
//!   (both lock calls serialize on the inode's lock context) and refuses; one admitted
//!   before it is drained before `Retired`. Dropping a section unlocks **before** it releases
//!   the permit, also on unwind; a failed unlock retires the reader.
//! - Every reader latches the highest state it saw. A later read of a lower state (incoherent
//!   publication), a short or foreign read or an unknown word permanently retires it.
#![forbid(unsafe_code)]

use super::{Latch, Revocation};
use crate::service::launch_uapi::{self, CellKind, SealedCell};
use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{FlockOperation, flock};
use std::{
    os::fd::{AsFd, OwnedFd},
    sync::{
        Arc, Mutex, MutexGuard, TryLockError,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

/// One slice of a bounded drain or lock wait.
const SLICE: Duration = Duration::from_millis(1);

/// The published state of one generation. Ordered: a state never follows a later one.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum GenerationState {
    Live = 0,
    Closing = 1,
    Retired = 2,
}

impl GenerationState {
    const ALL: [Self; 3] = [Self::Live, Self::Closing, Self::Retired];

    /// The cell word that publishes this state of `generation`.
    pub(crate) const fn word(self, generation: u64) -> u64 {
        match self {
            Self::Live => generation,
            Self::Closing => !generation,
            Self::Retired => 0,
        }
    }

    /// The state `word` publishes for `generation`; `None` for anything else, a torn mix
    /// included.
    pub(crate) fn decode(word: u64, generation: u64) -> Option<Self> {
        if !carried(generation) {
            return None;
        }
        Self::ALL
            .into_iter()
            .find(|state| state.word(generation) == word)
    }
}

/// A generation the encoding can carry: neither of its words is `Retired`'s.
pub(crate) const fn carried(generation: u64) -> bool {
    generation != 0 && generation != u64::MAX
}

/// What a revocation achieved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Revoked {
    /// Every prior authorization and shared section drained, then `Retired` was published.
    Acknowledged,
    /// The drain timed out and the activation was fenced. No success is claimed.
    Fenced,
}

/// The supervisor's side: the sole writer mapping and its own lock description.
pub(crate) struct GenerationWriter {
    cell: SealedCell,
    lock: OwnedFd,
    generation: u64,
    /// `Closing` was latched: no new local authorization starts.
    closing: AtomicBool,
    /// Serializes the supervisor's transitions with every live local authorization.
    serial: Mutex<()>,
    /// The one transition owner: held for a whole revocation (closure, publication, both
    /// drains, retirement). `drained` records that both drains were confirmed.
    owner: Mutex<Transition>,
    /// The terminal revocation outcome: 0 none, 1 acknowledged, 2 fenced.
    outcome: AtomicU8,
}

/// The transition owner's own state.
#[derive(Default)]
struct Transition {
    /// Both drains (serial and exclusive lock) confirmed; `Retired` is published.
    drained: bool,
}

impl GenerationWriter {
    /// A fresh `Live` cell for `generation`, its separate lock description, and an
    /// independent read-only description for the actor (record 8).
    ///
    /// # Errors
    ///
    /// The generation cannot be carried, or the cell cannot be created or reopened.
    pub(crate) fn create(generation: u64) -> Result<(Self, OwnedFd)> {
        ensure!(carried(generation), "generation");
        let cell =
            SealedCell::create(CellKind::Generation, GenerationState::Live.word(generation))?;
        let lock = cell.open_read_only()?;
        let reader = cell.open_read_only()?;
        let writer = Self {
            cell,
            lock,
            generation,
            closing: AtomicBool::new(false),
            serial: Mutex::new(()),
            owner: Mutex::new(Transition::default()),
            outcome: AtomicU8::new(0),
        };
        Ok((writer, reader))
    }

    /// `(device, inode, size)` of the cell.
    ///
    /// # Errors
    ///
    /// `fstat` fails.
    pub(crate) fn identity(&self) -> Result<(u64, u64, u64)> {
        self.cell.identity()
    }

    /// The state the writer's own mapping publishes.
    pub(crate) fn state(&self) -> Option<GenerationState> {
        GenerationState::decode(self.cell.load(), self.generation)
    }

    /// Still `Live` and not closing.
    pub(crate) fn live(&self) -> bool {
        !self.closing.load(Ordering::SeqCst) && self.state() == Some(GenerationState::Live)
    }

    /// The first finished revocation, if any.
    pub(crate) fn revoked(&self) -> Option<Revoked> {
        match self.outcome.load(Ordering::SeqCst) {
            1 => Some(Revoked::Acknowledged),
            2 => Some(Revoked::Fenced),
            _ => None,
        }
    }

    /// Runs `apply` only while the generation is live, serialized with every supervisor
    /// transition: a revocation drains it before acknowledging, and none starts after
    /// `Closing`. The wait for the serial lock is bounded by `until`.
    ///
    /// # Errors
    ///
    /// Not live, or the cutoff passed.
    pub(crate) fn authorize<T>(&self, until: Instant, apply: impl FnOnce() -> T) -> Result<T> {
        let _serial = self
            .serial_until(until)
            .context("generation authorization")?;
        ensure!(self.live(), "generation not live");
        ensure!(Instant::now() < until, "authorization cutoff");
        Ok(apply())
    }

    fn serial_until(&self, until: Instant) -> Option<MutexGuard<'_, ()>> {
        loop {
            match self.serial.try_lock() {
                Ok(guard) => return Some(guard),
                Err(TryLockError::Poisoned(poisoned)) => return Some(poisoned.into_inner()),
                Err(TryLockError::WouldBlock) if Instant::now() < until => {
                    std::thread::sleep(SLICE)
                }
                Err(TryLockError::WouldBlock) => return None,
            }
        }
    }

    /// The revocation's terminal outcome, run by the one transition owner: latches and
    /// publishes `Closing`, drains every local authorization (the serial lock) and every
    /// shared section (`LOCK_EX`) within `drain`, then publishes `Retired`. On timeout `fence`
    /// kills the activation and the result is [`Revoked::Fenced`]; `Retired` is published
    /// only if a second bounded window confirms both drains. Idempotent: every later or
    /// concurrent call waits for the owner and returns the same terminal outcome.
    pub(crate) fn revoke(&self, drain: Duration, fence: &mut dyn FnMut()) -> Revoked {
        let Some(mut owner) = self.owner() else {
            fence();
            return self.finish(Revoked::Fenced);
        };
        if let Some(outcome) = self.revoked() {
            return outcome;
        }
        // Under the owner: closure and `Closing` are one step, never overtaken.
        self.closing.store(true, Ordering::SeqCst);
        if self.state() == Some(GenerationState::Live) {
            self.cell
                .publish(GenerationState::Closing.word(self.generation));
        }
        if self.drain_both(&mut owner, Instant::now() + drain) {
            return self.finish(Revoked::Acknowledged);
        }
        fence();
        self.drain_both(&mut owner, Instant::now() + drain);
        self.finish(Revoked::Fenced)
    }

    /// After a fenced revocation (the activation killed and reaped), confirms both drains
    /// within `drain` and publishes `Retired`. `true` once both drains are confirmed; the
    /// outcome stays [`Revoked::Fenced`]. Never confirms an unrevoked generation.
    pub(crate) fn settle(&self, drain: Duration) -> bool {
        let Some(mut owner) = self.owner() else {
            return false;
        };
        self.revoked().is_some() && self.drain_both(&mut owner, Instant::now() + drain)
    }

    /// The transition owner. A poisoned owner is never recovered.
    fn owner(&self) -> Option<MutexGuard<'_, Transition>> {
        self.owner.lock().ok()
    }

    /// Under the owner: the serial lock (every local authorization drained) and the
    /// exclusive lock (every shared section drained) before `until`, then `Retired`.
    fn drain_both(&self, owner: &mut Transition, until: Instant) -> bool {
        if owner.drained {
            return true;
        }
        let Some(serial) = self.serial_until(until) else {
            return false;
        };
        if !self.drain(until) {
            return false;
        }
        self.cell
            .publish(GenerationState::Retired.word(self.generation));
        owner.drained = true;
        drop(serial);
        true
    }

    /// Records the terminal outcome once; the first one stands.
    fn finish(&self, outcome: Revoked) -> Revoked {
        let code = match outcome {
            Revoked::Acknowledged => 1,
            Revoked::Fenced => 2,
        };
        let _ = self
            .outcome
            .compare_exchange(0, code, Ordering::SeqCst, Ordering::SeqCst);
        self.revoked().unwrap_or(Revoked::Fenced)
    }

    /// `LOCK_EX | LOCK_NB` until `until`. Success keeps the lock for the writer's lifetime.
    fn drain(&self, until: Instant) -> bool {
        loop {
            match flock(&self.lock, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return true,
                Err(rustix::io::Errno::WOULDBLOCK | rustix::io::Errno::INTR)
                    if Instant::now() < until =>
                {
                    std::thread::sleep(SLICE);
                }
                Err(_) => return false,
            }
        }
    }
}

struct ReaderInner {
    fd: OwnedFd,
    identity: (u64, u64, u64),
    generation: u64,
    /// The in-process permit: at most one shared section of this description at a time.
    busy: AtomicBool,
    highest: AtomicU8,
    latch: Latch,
    /// Test probe: another description of the cell; at each permit release it records
    /// whether this description's shared lock was already gone.
    #[cfg(test)]
    probe: std::sync::OnceLock<(OwnedFd, Mutex<Vec<bool>>)>,
}

/// The actor's independent read-only description of its registration's cell.
#[derive(Clone)]
pub(crate) struct GenerationReader(Arc<ReaderInner>);

impl GenerationReader {
    /// Adopts the description received in record 8: a sealed `CELL_SIZE` regular memfd,
    /// opened read-only, with the registered identity, publishing `Live` for `generation`.
    ///
    /// # Errors
    ///
    /// Any mismatch.
    pub(crate) fn adopt(fd: OwnedFd, identity: (u64, u64, u64), generation: u64) -> Result<Self> {
        ensure!(carried(generation), "generation");
        let word = launch_uapi::check_received(fd.as_fd(), CellKind::Generation, identity)?;
        ensure!(
            GenerationState::decode(word, generation) == Some(GenerationState::Live),
            "generation not live at registration"
        );
        Ok(Self(Arc::new(ReaderInner {
            fd,
            identity,
            generation,
            busy: AtomicBool::new(false),
            highest: AtomicU8::new(GenerationState::Live as u8),
            latch: Latch::default(),
            #[cfg(test)]
            probe: std::sync::OnceLock::new(),
        })))
    }

    /// Permanently retires this reader: every later section and check refuses.
    pub(crate) fn retire(&self) {
        self.0.latch.trip();
    }

    pub(crate) fn retired(&self) -> bool {
        self.0.latch.tripped()
    }

    /// One coherent observation of the pinned inode (type, identity, seals, read-only
    /// access, kind) by an exact read of a known state, never below the highest state already
    /// seen. Anything else, and any state past `Live`, retires the reader.
    pub(crate) fn observe(&self) -> Option<GenerationState> {
        let word =
            launch_uapi::check_received(self.0.fd.as_fd(), CellKind::Generation, self.0.identity)
                .ok();
        let state = word.and_then(|w| GenerationState::decode(w, self.0.generation));
        let Some(state) = state else {
            self.retire();
            return None;
        };
        let prior = self.0.highest.fetch_max(state as u8, Ordering::SeqCst);
        if (state as u8) < prior {
            self.retire();
            return None;
        }
        if state != GenerationState::Live {
            self.retire();
        }
        Some(state)
    }

    /// Not retired and publishing `Live` now.
    pub(crate) fn live(&self) -> bool {
        !self.retired() && self.observe() == Some(GenerationState::Live) && !self.retired()
    }

    /// One shared section: the in-process permit, then `LOCK_SH | LOCK_NB`, then `Live`
    /// under the lock. It never waits: a busy permit or an exclusive holder refuses.
    ///
    /// # Errors
    ///
    /// Retired, busy, locked out or not `Live`. A lockout or a state past `Live` retires.
    pub(crate) fn section(&self) -> Result<Section> {
        ensure!(!self.retired(), "generation retired");
        let permit = Permit::take(&self.0).context("effect section busy")?;
        if flock(&self.0.fd, FlockOperation::NonBlockingLockShared).is_err() {
            self.retire();
            drop(permit);
            bail!("generation locked for revocation");
        }
        let section = Section {
            reader: self.clone(),
            _permit: permit,
        };
        ensure!(self.live(), "generation not live");
        Ok(section)
    }
}

impl Revocation for GenerationReader {
    fn revoked(&self) -> bool {
        !self.live()
    }
}

/// A registered link's revocation: its own latch or the shared generation state.
struct LinkRevocation {
    latch: Latch,
    reader: GenerationReader,
}

impl Revocation for LinkRevocation {
    fn revoked(&self) -> bool {
        self.latch.tripped() || self.reader.revoked()
    }
}

/// The revocation hook a registered link hands every operation context.
pub(crate) fn link_revocation(latch: Latch, reader: GenerationReader) -> Arc<dyn Revocation> {
    Arc::new(LinkRevocation { latch, reader })
}

/// The owned, `Send` in-process permit. Released only after the shared lock is dropped.
struct Permit(Arc<ReaderInner>);

impl Permit {
    fn take(inner: &Arc<ReaderInner>) -> Option<Self> {
        inner
            .busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(Arc::clone(inner)))
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        #[cfg(test)]
        if let Some((probe, seen)) = self.0.probe.get() {
            // `LOCK_EX` on another description succeeds only once no shared lock remains.
            let free = flock(probe, FlockOperation::NonBlockingLockExclusive).is_ok();
            if free {
                let _ = flock(probe, FlockOperation::Unlock);
            }
            seen.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(free);
        }
        self.0.busy.store(false, Ordering::Release);
    }
}

/// One held shared section of the generation lock. `Send`; never held across an RPC, a
/// manager query, journal I/O, a blocking wait or an await.
pub(crate) struct Section {
    reader: GenerationReader,
    _permit: Permit,
}

impl Section {
    /// Still `Live` under the held lock.
    pub(crate) fn live(&self) -> bool {
        self.reader.live()
    }
}

impl Drop for Section {
    /// `LOCK_UN` first; the permit field drops only after this body, so another local holder
    /// can never start while this description still holds the lock.
    fn drop(&mut self) {
        if flock(&self.reader.0.fd, FlockOperation::Unlock).is_err() {
            self.reader.retire();
        }
    }
}

/// One liveness probe: `true` while its source is intact.
pub(crate) type Probe = Box<dyn FnMut() -> bool + Send>;

/// Every source whose loss must revoke an idle registered pair (ADR 0101 A.4). The fields
/// are all required, so no watch can be armed with one missing.
pub(crate) struct IdleSources {
    /// The birth task's original pidfd.
    pub(crate) actor: Probe,
    /// The registration channel.
    pub(crate) channel: Probe,
    /// The actor's exec monitor.
    pub(crate) actor_monitor: Probe,
    /// The supervisor main task's exec monitor.
    pub(crate) supervisor_monitor: Probe,
    /// The manager's answer for the registered unit.
    pub(crate) manager: Probe,
}

impl IdleSources {
    /// Every source still intact; the first loss ends the round.
    fn intact(&mut self) -> bool {
        (self.actor)()
            && (self.channel)()
            && (self.actor_monitor)()
            && (self.supervisor_monitor)()
            && (self.manager)()
    }
}

/// Supervisor-side loss watch: every `tick` all [`IdleSources`] are probed; on the first
/// loss (or once `stop` trips) the watch ends, revoking on loss and fencing the whole
/// activation on a drain timeout. The thread's result is the revocation it ran, if any;
/// the same terminal outcome is also the writer's ([`GenerationWriter::revoked`]).
///
/// # Errors
///
/// The watch thread could not be spawned.
pub(crate) fn watch_loss(
    writer: Arc<GenerationWriter>,
    mut sources: IdleSources,
    mut fence: impl FnMut() + Send + 'static,
    (tick, drain): (Duration, Duration),
    stop: Latch,
) -> std::io::Result<std::thread::JoinHandle<Option<Revoked>>> {
    std::thread::Builder::new()
        .name("arxd-generation-watch".into())
        .spawn(move || {
            loop {
                if stop.tripped() || !writer.live() {
                    return None;
                }
                if !sources.intact() {
                    return Some(writer.revoke(drain, &mut fence));
                }
                std::thread::sleep(tick);
            }
        })
}

/// Retires a registered pair's generation and its held subtree: revokes (fencing by the
/// reap on a drain timeout), always reaps exactly once, and after a fenced revocation
/// confirms both drains. A failed reap or an unconfirmed drain is an error, never a
/// retirement success.
///
/// # Errors
///
/// The reap failed, or the drain could not be confirmed after a fence.
pub(crate) fn retire(
    writer: Option<&GenerationWriter>,
    drain: Duration,
    mut reap: impl FnMut() -> Result<()>,
) -> Result<()> {
    let mut reaped: Option<Result<()>> = None;
    let mut fence = || {
        if reaped.is_none() {
            reaped = Some(reap());
        }
    };
    let revoked = writer.map(|writer| writer.revoke(drain, &mut fence));
    fence();
    reaped.unwrap_or_else(|| Err(anyhow::anyhow!("held subtree not reaped")))?;
    match (writer, revoked) {
        (Some(writer), Some(Revoked::Fenced)) => {
            ensure!(
                writer.settle(drain),
                "generation drain unconfirmed after the fence"
            );
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
#[path = "generation_tests.rs"]
mod tests;
