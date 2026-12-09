//! Actor-side public effect grants (alignment §4.5, A1).
//!
//! The service registers an `EffectGrant` under its release guards and pushes the fixed wire
//! form here. Each start or stop `WriteFence` bound from [`PublicEffects::fence`] checks, under
//! the actor-local grant lock and for every possible write poll: not revoked, the exact boot,
//! operation and kind, and `CLOCK_MONOTONIC` strictly below the grant deadline. A pass bumps an
//! in-flight counter and returns a `Send` RAII token (never a std lock guard) whose drop
//! releases it. `Revoke(epoch)` refuses every later poll, waits for in-flight to drain and
//! reports each held grant as `Delivered`, or `Uncertain` when a write was in flight across the
//! revoke. A lapsed lease refuses with no actor contact. Nothing outside tests binds it until
//! F-3b composes the actor protocol.
#![forbid(unsafe_code)]

#[cfg(test)]
mod tests;

use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use super::WriteFence;
use crate::{mcp::vm::linux_test_run::BootIdentity, vm::Id};

/// Fixed wire size of one pushed grant (mirrors the service `GRANT_WIRE`).
const GRANT_WIRE: usize = 101;
const MAGIC: &[u8; 4] = b"ARXG";

/// The single physical operation a grant authorizes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) enum EffectKind {
    Clone = 1,
    Start = 2,
    Stop = 3,
}

/// Outcome of the effects started under one grant, as reported in the revoke ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::vm) enum EffectReport {
    Delivered,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Grant {
    boot: Id,
    operation: Id,
    kind: EffectKind,
    epoch: u64,
    deadline_ms: u64,
}

impl Grant {
    fn decode(wire: &[u8]) -> Option<(Id, Self)> {
        let wire: &[u8; GRANT_WIRE] = wire.try_into().ok()?;
        let id = |at: usize| -> Option<Id> { wire[at..at + 16].try_into().ok() };
        let word = |at: usize| wire[at..at + 8].try_into().ok().map(u64::from_le_bytes);
        let kind = match wire[52] {
            1 => EffectKind::Clone,
            2 => EffectKind::Start,
            3 => EffectKind::Stop,
            _ => return None,
        };
        let (grant_id, boot, operation) = (id(4)?, id(20)?, id(36)?);
        let ok = &wire[..4] == MAGIC
            && [grant_id, boot, operation].iter().all(|v| *v != [0; 16])
            && wire[53..85].iter().any(|b| *b != 0);
        let grant = Self {
            boot,
            operation,
            kind,
            epoch: word(85)?,
            deadline_ms: word(93)?,
        };
        ok.then_some((grant_id, grant))
    }
}

#[derive(Default)]
struct State {
    revoked: bool,
    inflight: u32,
    grants: BTreeMap<Id, Grant>,
    effects: BTreeMap<Id, EffectReport>,
}

struct Shared {
    epoch: u64,
    clock: Box<dyn Fn() -> io::Result<u64> + Send + Sync>,
    state: Mutex<State>,
    drained: Condvar,
}

/// The actor-local grant table for one release epoch.
#[derive(Clone)]
pub(in crate::vm) struct PublicEffects(Arc<Shared>);

impl PublicEffects {
    /// `clock` returns `CLOCK_MONOTONIC` milliseconds in the service's paired domain; a clock
    /// error refuses every accept and poll.
    pub(in crate::vm) fn new(
        epoch: u64,
        clock: impl Fn() -> io::Result<u64> + Send + Sync + 'static,
    ) -> Option<Self> {
        (epoch != 0).then(|| {
            Self(Arc::new(Shared {
                epoch,
                clock: Box::new(clock),
                state: Mutex::default(),
                drained: Condvar::new(),
            }))
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Accepts a pushed grant or its renewal. Refuses after revoke, on another epoch, at or
    /// past the deadline, or when a renewal would rebind the boot, operation or kind.
    pub(in crate::vm) fn accept(&self, wire: &[u8]) -> bool {
        let Some((id, grant)) = Grant::decode(wire) else {
            return false;
        };
        let mut state = self.state();
        let rebinds = state.grants.get(&id).is_some_and(|held| {
            (held.boot, held.operation, held.kind) != (grant.boot, grant.operation, grant.kind)
        });
        if state.revoked
            || rebinds
            || grant.epoch != self.0.epoch
            || !(self.0.clock)().is_ok_and(|now| now < grant.deadline_ms)
        {
            return false;
        }
        state.grants.insert(id, grant);
        true
    }

    /// The write fence for one exact boot and operation; bind it as the A1 start fence or the
    /// post-`Started` stop fence.
    pub(in crate::vm) fn fence(
        &self,
        boot: &BootIdentity,
        operation: Id,
        kind: EffectKind,
    ) -> Arc<dyn WriteFence> {
        Arc::new(BoundFence {
            effects: self.clone(),
            boot: boot.boot_id,
            operation,
            kind,
        })
    }

    /// `Revoke(epoch)`: refuses every later poll, waits up to `wait` for in-flight writes to
    /// drain, then reports every held grant. `None` (another epoch, or a write still in
    /// flight) sends no ACK, so the service keeps its charges unconfirmed.
    pub(in crate::vm) fn revoke(
        &self,
        epoch: u64,
        wait: Duration,
    ) -> Option<Vec<(Id, EffectReport)>> {
        if epoch != self.0.epoch {
            return None;
        }
        let mut state = self.state();
        state.revoked = true;
        let (mut state, _) = self
            .0
            .drained
            .wait_timeout_while(state, wait, |s| s.inflight > 0)
            .unwrap_or_else(PoisonError::into_inner);
        if state.inflight > 0 {
            return None;
        }
        let grants = std::mem::take(&mut state.grants);
        let report = |id: &Id| state.effects.get(id).copied();
        Some(
            grants
                .keys()
                .map(|id| (*id, report(id).unwrap_or(EffectReport::Delivered)))
                .collect(),
        )
    }
}

struct BoundFence {
    effects: PublicEffects,
    boot: Id,
    operation: Id,
    kind: EffectKind,
}

impl WriteFence for BoundFence {
    fn acquire(&self) -> io::Result<Box<dyn Send>> {
        let refused = || io::Error::new(io::ErrorKind::PermissionDenied, "public effect revoked");
        let mut state = self.effects.state();
        let now = (self.effects.0.clock)().map_err(|_| refused())?;
        let granted = state.grants.iter().find(|(_, g)| {
            (g.boot, g.operation, g.kind) == (self.boot, self.operation, self.kind)
                && now < g.deadline_ms
        });
        let grant = match granted {
            Some((id, _)) if !state.revoked => *id,
            _ => return Err(refused()),
        };
        state.inflight = state.inflight.checked_add(1).ok_or_else(refused)?;
        state
            .effects
            .entry(grant)
            .or_insert(EffectReport::Delivered);
        Ok(Box::new(InFlight {
            effects: self.effects.clone(),
            grant,
        }))
    }
}

/// One possible write in flight; dropping it after a revoke charges the grant `Uncertain`.
struct InFlight {
    effects: PublicEffects,
    grant: Id,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let mut state = self.effects.state();
        state.inflight = state.inflight.saturating_sub(1);
        if state.revoked {
            state.effects.insert(self.grant, EffectReport::Uncertain);
        }
        drop(state);
        self.effects.0.drained.notify_all();
    }
}
