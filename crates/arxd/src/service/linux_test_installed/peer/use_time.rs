//! A through use (ADR 0101 A.2–A.6, D2-2 C4): the operation guard of the frozen child row,
//! production operation contexts, and the shared section that orders every local effect with
//! revocation. **Unverified on real hardware.**
//!
//! - [`operation`] creates the one non-renewable context of a guest operation from the
//!   registered link: its launch ID and generation, the request, the exact attempt and the
//!   earliest cutoff, revoked through the link's shared generation state.
//! - [`ChildUse`] is what `InstalledIssuer::child` binds **before** it reads scope or waits:
//!   the entered context, the issuer's address and the attempt. It bounds the registry lock
//!   wait by the original cutoff and, after the complete child proof exists, revalidates the
//!   same guard before the proof is returned. The address only keeps one context to one
//!   issuer; it authenticates nothing. Dropping an unfinished guard cancels the operation.
//! - [`effect_section`] is taken **last** at a local effect, after every RPC, endpoint and
//!   leaf re-observation: a nonblocking shared generation lock (one holder per process),
//!   then the original binding, the live census (peers, monitors, generation object, roster),
//!   cancellation, revocation and a fresh cutoff. It covers exactly one local transition or
//!   one nonblocking write/flush poll and must never span an RPC, manager I/O, journal I/O, a
//!   blocking wait or an await.
//!
//! Production always needs the registered link; only `#[cfg(test)]` builds without one
//! accept a missing link so the frozen fixtures keep running.
#![forbid(unsafe_code)]

use super::{
    EXCHANGE_LIMIT, OperationBinding, OperationContext, Purpose,
    generation::Section,
    registered::{LinkAuthority, Refused, registered_link},
    shortened,
};
use std::{
    sync::{Arc, Mutex, MutexGuard, TryLockError},
    time::{Duration, Instant},
};

/// One slice of a bounded registry-lock wait.
const SLICE: Duration = Duration::from_millis(1);

fn refused<E>(_: E) -> Refused {
    Refused
}

/// The guest operation context for `request` and the attempt's spawn ID, bounded by
/// `cutoff`, or `None` without a registered link (only tests run without one; production
/// then refuses every use).
pub(crate) fn operation(
    request: [u8; 16],
    attempt: [u8; 16],
    cutoff: Instant,
) -> Option<OperationContext> {
    let link = registered_link()?;
    Some(operation_for(link.as_ref(), request, attempt, cutoff))
}

/// [`operation`] over an explicit link.
pub(crate) fn operation_for(
    link: &dyn LinkAuthority,
    request: [u8; 16],
    attempt: [u8; 16],
    cutoff: Instant,
) -> OperationContext {
    let facts = link.facts();
    OperationContext::new(
        OperationBinding {
            registration: facts.launch_id,
            generation: facts.generation,
            request,
            attempt,
            purpose: Purpose::Operation,
            // Unpinned, the binding is malformed and the operation refuses everywhere.
            issuer: link.issuer_view(),
        },
        cutoff,
        link.revocation(),
    )
}

/// The context is a guest operation of the published registration, unexpired and live.
fn check_bound(
    link: &dyn LinkAuthority,
    context: &OperationContext,
    now: Instant,
) -> Result<(), Refused> {
    let facts = link.facts();
    let binding = context.binding();
    if binding.purpose != Purpose::Operation
        || (binding.registration, binding.generation) != (facts.launch_id, facts.generation)
    {
        return Err(Refused);
    }
    context.check(now).map_err(refused)
}

/// The generation's shared state is still `Live` for the link.
fn generation_live(link: &dyn LinkAuthority) -> Result<(), Refused> {
    match link.generation() {
        Some(reader) if reader.live() => Ok(()),
        _ => Err(Refused),
    }
}

/// The child row's operation guard (`InstalledIssuer::child`, native.rs:149–160).
pub(crate) struct ChildUse {
    issuer: usize,
    attempt: [u8; 16],
    context: Option<OperationContext>,
    link: Option<Arc<dyn LinkAuthority>>,
    /// This use's own limit, `entry + EXCHANGE_LIMIT`, already folded into the operation's
    /// shared cutoff (only it bounds a context-free test use).
    own: Instant,
    done: bool,
}

impl ChildUse {
    /// Binds the entered operation to `issuer` (its address while borrowed) and `attempt`
    /// (the spawn attempt ID the child verb carries) before any scope read or wait. The
    /// operation's **shared** cutoff is shortened to `min(enclosing, entry + 2 s)`, so every
    /// later exchange, wait and use of the operation keeps the earliest limit.
    ///
    /// # Errors
    ///
    /// No registered link (production), no entered context with one, another purpose,
    /// attempt, registration, generation or issuer, an expired, cancelled or revoked
    /// context, or a failed census. The operation is cancelled.
    pub(crate) fn begin(issuer: usize, attempt: [u8; 16]) -> Result<Self, Refused> {
        let own = shortened(None, Instant::now(), EXCHANGE_LIMIT);
        let context = OperationContext::current();
        if let Some(context) = &context {
            context.shorten(own);
        }
        let guard = Self {
            issuer,
            attempt,
            context,
            link: registered_link(),
            own,
            done: false,
        };
        guard.valid(issuer)?;
        Ok(guard)
    }

    /// The earliest limit now: the operation's shared cutoff (which nested exchanges may
    /// have shortened since) and this use's own.
    fn cutoff(&self) -> Instant {
        self.context
            .as_ref()
            .map_or(self.own, |context| context.cutoff().min(self.own))
    }

    /// Before the earliest limit, sampled now, and the context still valid now.
    fn in_time(&self) -> Result<(), Refused> {
        let now = Instant::now();
        if now >= self.cutoff() {
            return Err(Refused);
        }
        match &self.context {
            Some(context) => context.check(now).map_err(refused),
            None => Ok(()),
        }
    }

    fn valid(&self, issuer: usize) -> Result<(), Refused> {
        if issuer != self.issuer || issuer == 0 {
            return Err(Refused);
        }
        self.in_time()?;
        if let Some(context) = &self.context {
            let binding = context.binding();
            if binding.purpose != Purpose::Operation || binding.attempt != self.attempt {
                return Err(Refused);
            }
            context.bind_issuer(issuer).map_err(refused)?;
        }
        match (&self.link, &self.context) {
            (Some(link), Some(context)) => {
                check_bound(link.as_ref(), context, Instant::now())?;
                link.census().map_err(refused)?;
                generation_live(link.as_ref())?;
            }
            (Some(_), None) => return Err(Refused),
            #[cfg(test)]
            (None, _) => {}
            #[cfg(not(test))]
            (None, _) => return Err(Refused),
        }
        // Time and the context again, sampled after the final census.
        self.in_time()
    }

    /// Locks `registry` without an unbounded wait: the operation's earliest cutoff and its
    /// cancellation and revocation end the wait, and an acquired lock is refused (and
    /// released) if they ended meanwhile; a poisoned lock refuses.
    ///
    /// # Errors
    ///
    /// The cutoff passed, the operation ended, or the lock is poisoned.
    pub(crate) fn lock<'m, T>(&self, registry: &'m Mutex<T>) -> Result<MutexGuard<'m, T>, Refused> {
        loop {
            match registry.try_lock() {
                Ok(guard) => {
                    self.in_time()?;
                    return Ok(guard);
                }
                Err(TryLockError::Poisoned(_)) => return Err(Refused),
                Err(TryLockError::WouldBlock) => {
                    self.in_time()?;
                    let left = self.cutoff().saturating_duration_since(Instant::now());
                    std::thread::sleep(SLICE.min(left));
                }
            }
        }
    }

    /// After the complete child proof exists: the same issuer, the same context still
    /// entered on this thread, unexpired, uncancelled and unrevoked, and the registration's
    /// live census and generation, with time sampled again after that census. The
    /// provisional proof is returned only on success.
    ///
    /// # Errors
    ///
    /// Any difference; the operation is cancelled.
    pub(crate) fn complete(mut self, issuer: usize) -> Result<(), Refused> {
        if let Some(context) = &self.context {
            context.expect_current().map_err(refused)?;
        }
        self.valid(issuer)?;
        self.done = true;
        Ok(())
    }
}

impl Drop for ChildUse {
    fn drop(&mut self) {
        if !self.done
            && let Some(context) = &self.context
        {
            context.cancel();
        }
    }
}

/// One local effect's use-time guard: a held shared generation section with the binding,
/// census, cancellation, revocation and cutoff rechecked under it. `Send`.
pub(crate) struct EffectSection {
    _section: Option<Section>,
}

/// Takes the operation's shared section last and rechecks under it. Never waits.
///
/// # Errors
///
/// No registered link (production) or no context with one; a busy local holder, an
/// exclusive (revoking) supervisor or a non-`Live` generation; any failed recheck.
pub(crate) fn effect_section(context: Option<&OperationContext>) -> Result<EffectSection, Refused> {
    match (registered_link(), context) {
        (Some(link), Some(context)) => {
            check_bound(link.as_ref(), context, Instant::now())?;
            let reader = link.generation().ok_or(Refused)?;
            let section = reader.section().map_err(refused)?;
            link.census().map_err(refused)?;
            check_bound(link.as_ref(), context, Instant::now())?;
            if !section.live() {
                return Err(Refused);
            }
            Ok(EffectSection {
                _section: Some(section),
            })
        }
        (Some(_), None) => Err(Refused),
        #[cfg(test)]
        (None, context) => {
            if let Some(context) = context {
                context.check(Instant::now()).map_err(refused)?;
            }
            Ok(EffectSection { _section: None })
        }
        #[cfg(not(test))]
        (None, _) => Err(Refused),
    }
}

#[cfg(test)]
#[path = "use_time_tests.rs"]
pub(crate) mod tests;
