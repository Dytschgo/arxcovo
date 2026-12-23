//! Guest route (alignment §4.6–§4.8): the service-side [`ActorBackendProxy`] behind
//! `LiveBackendPort`, the actor-side [`ActorGuest`] (the sole non-test constructor of
//! `NativeGuestCustody` and therefore of `NativeLinuxFence`), the actor's journal proxy and the
//! service's journal server.
//!
//! Public Start and graceful Stop spend their `DeliveryGuard` on the service: the wire grant is
//! registered inside `deliver` and pushed with the request afterwards; the actor accepts it into
//! `PublicEffects` and binds the A1 start fence (or the stop fence) before any Go or `cont`.
//! Without a bound fence the custody refuses Go and `cont`. Readiness is re-checked by the
//! service against the challenge it issued. The journal proxy forwards typed calls; the service
//! applies them with its **own** ledger authority and re-seals closure reports against its own
//! leaf and pidfd observations (`seal_remote_same_boot`). No proof, wait, `Instant` or permit
//! is ever encoded.
//!
//! The actor's replies are dispositions, never evidence: readiness returns the raw `HelloAck`
//! frame, which the service verifies with its own challenge and its own ledger's running
//! record; a release is minted only when the service's ledger holds the boot's record closed
//! or itself cancelled the boot's unused reservation permission (ADR 0096 addition);
//! storage settles only through the service's own storage custody. Guest link loss is polled
//! over the control lane and drops the service-side readiness sender while the actor lives.
#![forbid(unsafe_code)]

mod actor;
#[cfg(test)]
#[path = "tests/guest.rs"]
mod tests;

pub(super) use actor::ActorGuest;
#[cfg(test)]
use actor::bind_fence;

use super::{ActorRpc, JournalServer, LedgerView, LocalCancel};
use crate::{
    mcp::vm::linux_test_run::{
        BootIdentity, DeliveryGuard, GracefulStop, Guarded, LiveBoot, OfflineTestVm,
        ReadinessChallenge, ReadinessWitness, ReleaseEvidence, StorageRelease,
    },
    service::linux_test_installed::{
        clock::PairedClock,
        protocol::{Scope, Verb},
        runtime::{BoxFuture, LiveBackendPort},
    },
    vm::Id,
};
use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio::{sync::watch, time::Instant as TokioInstant};

/// Extra allowance for the session round trip beyond the operation's own budget.
const SLACK: Duration = Duration::from_secs(2);
const LOSS_POLL: Duration = Duration::from_millis(250);
/// Deadline of one guest-link poll on the control lane.
const LINK_POLL: Duration = Duration::from_secs(2);
/// Largest `HelloAck` frame the actor may relay for the service to verify.
const READY_FRAME_MAX: usize = 1024;
const KIND_START: u8 = 2;
const KIND_STOP: u8 = 3;

/// Service-side issuer of wire grants (`ARXG`, 101 bytes), registered under the release
/// guards inside `DeliveryFence::deliver`. `None` refuses the transfer.
pub(crate) trait GrantIssuer: Send + Sync {
    fn issue(&self, boot: &BootIdentity, kind: u8, by_mono_ms: u64) -> Option<[u8; 101]>;
}

/// Refusing issuer for route tests: every guarded Start and Stop refuses before any effect.
/// Production mints through the service's armed delivery mint (`grants::issue_armed`).
#[cfg(test)]
pub(crate) struct UnissuedGrants;

#[cfg(test)]
impl GrantIssuer for UnissuedGrants {
    fn issue(&self, _: &BootIdentity, _: u8, _: u64) -> Option<[u8; 101]> {
        None
    }
}

/// The service's own storage custody for a disposed TEST generation: `(artifacts gone, claim
/// settled)`, observed by the service, never reported by the actor.
pub(crate) trait StorageSettlement: Send + Sync {
    fn settled(&self, offline: &OfflineTestVm) -> (bool, bool);
}

/// Settlement double for route tests: nothing settles and every claim stays charged.
/// Production settles only through the composed installed storage custody.
#[cfg(test)]
pub(crate) struct UnsettledStorage;

#[cfg(test)]
impl StorageSettlement for UnsettledStorage {
    fn settled(&self, _: &OfflineTestVm) -> (bool, bool) {
        (false, false)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) enum GuestCall {
    Start {
        boot: BootIdentity,
        grant: Vec<u8>,
        budget_ms: u64,
    },
    Ready {
        boot: BootIdentity,
        token: Id,
        budget_ms: u64,
    },
    Stop {
        boot: BootIdentity,
        grant: Vec<u8>,
        budget_ms: u64,
    },
    Release {
        boot: BootIdentity,
        force: bool,
        budget_ms: u64,
    },
    Dispose {
        offline: OfflineTestVm,
        budget_ms: u64,
    },
}

impl GuestCall {
    pub(super) const fn verb(&self) -> Verb {
        match self {
            Self::Start { .. } => Verb::GuestStart,
            Self::Ready { .. } => Verb::GuestReady,
            Self::Stop { .. } => Verb::GuestStop,
            Self::Release { force: true, .. } => Verb::GuestForce,
            Self::Release { force: false, .. } => Verb::GuestRecover,
            Self::Dispose { .. } => Verb::GuestDispose,
        }
    }
}

/// What the actor did, never a proof: the service mints every witness and evidence itself.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum GuestReply {
    Started,
    /// The hex `HelloAck` frame the guest answered the service's challenge with.
    Ready(String),
    /// The graceful stop released the boot (`false`: it needs a reap).
    Stopped(bool),
    Released,
    Disposed,
}

fn scope_for(vm: Id, boot: Id) -> Scope {
    Scope {
        transaction: boot,
        operation: vm,
        attempt: 1,
        writer_generation: 1,
        expected_revision: 1,
    }
}

fn budget(by: TokioInstant) -> u64 {
    let left = by.saturating_duration_since(TokioInstant::now());
    u64::try_from(left.as_millis()).unwrap_or(u64::MAX)
}

/// Longest slice of a release budget the local cancellation may use before the actor path.
const LOCAL_CANCEL: Duration = Duration::from_millis(250);

/// Per boot: Start transfers still inside their blocking request, and whether release sealed
/// the boot against new ones.
#[derive(Default)]
struct StartEntry {
    held: usize,
    sealed: bool,
}

type Starts = Arc<Mutex<HashMap<BootIdentity, StartEntry>>>;

/// One outstanding Start transfer of a boot, held from before grant issuance until the actor's
/// Start request returns (it moves into the blocking request, so a dropped caller keeps it
/// until the actor answers). Recovery never cancels a boot's permission while one is held.
struct StartHold {
    starts: Starts,
    boot: BootIdentity,
}

impl StartHold {
    /// `None` once release sealed the boot: no new grant, transfer or readiness follows.
    fn take(starts: &Starts, boot: BootIdentity) -> Option<Self> {
        let mut map = starts.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = map.entry(boot).or_default();
        if entry.sealed {
            return None;
        }
        entry.held += 1;
        Some(Self {
            starts: Arc::clone(starts),
            boot,
        })
    }
}

impl Drop for StartHold {
    fn drop(&mut self) {
        let mut starts = self.starts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = starts.get_mut(&self.boot) {
            entry.held = entry.held.saturating_sub(1);
            if entry.held == 0 && !entry.sealed {
                starts.remove(&self.boot);
            }
        }
    }
}

/// Service-side `LiveBackendPort` over the actor session. The one cached `Arc` is returned by
/// `NativeInstalledEffects::live_backend`; it holds no actor-side object.
pub(crate) struct ActorBackendProxy {
    rpc: Arc<dyn ActorRpc>,
    issuer: Arc<dyn GrantIssuer>,
    journal: std::sync::OnceLock<(Arc<dyn JournalServer>, Arc<dyn LedgerView>)>,
    storage: std::sync::OnceLock<Arc<dyn StorageSettlement>>,
    clock: Arc<PairedClock>,
    live: Arc<Mutex<HashMap<BootIdentity, watch::Sender<()>>>>,
    starts: Starts,
}

impl ActorBackendProxy {
    /// `journal` and `ledger` are the service's own journal server and ledger view for this
    /// session; `storage` is its storage custody.
    #[cfg(test)]
    pub(crate) fn new(
        rpc: Arc<dyn ActorRpc>,
        issuer: Arc<dyn GrantIssuer>,
        journal: (Arc<dyn JournalServer>, Arc<dyn LedgerView>),
        storage: Arc<dyn StorageSettlement>,
        clock: Arc<PairedClock>,
    ) -> Self {
        Self {
            journal: journal.into(),
            storage: storage.into(),
            ..Self::pre_route(rpc, issuer, clock)
        }
    }

    /// P0 proxy. Guest work stays closed until the service installs a ledger.
    pub(crate) fn pre_route(
        rpc: Arc<dyn ActorRpc>,
        issuer: Arc<dyn GrantIssuer>,
        clock: Arc<PairedClock>,
    ) -> Self {
        Self {
            rpc,
            issuer,
            journal: std::sync::OnceLock::new(),
            storage: std::sync::OnceLock::new(),
            clock,
            live: Arc::default(),
            starts: Arc::default(),
        }
    }

    pub(crate) fn bind_route_journal(
        &self,
        journal: (Arc<dyn JournalServer>, Arc<dyn LedgerView>),
    ) -> anyhow::Result<()> {
        self.journal
            .set(journal)
            .map_err(|_| anyhow::anyhow!("route journal already bound"))
    }

    pub(crate) fn bind_storage(&self, storage: Arc<dyn StorageSettlement>) -> anyhow::Result<()> {
        self.storage
            .set(storage)
            .map_err(|_| anyhow::anyhow!("storage settlement already bound"))
    }

    pub(crate) fn custody_bound(&self) -> bool {
        self.journal.get().is_some() && self.storage.get().is_some()
    }

    /// Release evidence for `boot`, minted only from the service ledger's closed record.
    fn released(&self, boot: BootIdentity) -> Option<ReleaseEvidence> {
        let closed = self.journal.get()?.1.closed(&boot);
        let ev = ReleaseEvidence::verified(boot, closed, closed)?;
        self.forget(&boot);
        Some(ev)
    }

    async fn call(&self, call: GuestCall, scope: Scope, timeout: Duration) -> Option<GuestReply> {
        self.call_held(call, scope, timeout, None).await
    }

    async fn call_held(
        &self,
        call: GuestCall,
        scope: Scope,
        timeout: Duration,
        hold: Option<StartHold>,
    ) -> Option<GuestReply> {
        self.storage.get()?;
        let rpc = Arc::clone(&self.rpc);
        let journal = Arc::clone(&self.journal.get()?.0);
        let body = serde_json::to_vec(&call).ok()?;
        let verb = call.verb();
        let joined = tokio::task::spawn_blocking(move || {
            let _hold = hold;
            rpc.call(
                verb,
                scope,
                body,
                timeout.saturating_add(SLACK),
                Some(&*journal),
            )
        });
        let (reply, body) = joined.await.ok()?.ok()?;
        (reply == Verb::Status).then_some(())?;
        serde_json::from_slice(&body).ok()
    }

    /// Issues and registers the grant inside the guarded transfer; never holds guards across
    /// the request.
    fn grant(
        &self,
        fence: &DeliveryGuard,
        boot: BootIdentity,
        by: TokioInstant,
        kind: u8,
    ) -> Option<Vec<u8>> {
        self.storage.get()?;
        self.journal.get()?;
        let now = self.clock.sample().ok()?.release().monotonic_ms;
        let deadline_ms = now.checked_add(budget(by))?;
        let mut issued = None;
        let grants = &self.issuer;
        fence
            .deliver(boot, by, &mut || {
                issued = Some(
                    grants
                        .issue(&boot, kind, deadline_ms)
                        .context("grant refused")?,
                );
                Ok(())
            })
            .ok()?;
        issued.map(|g| g.to_vec())
    }

    /// Durable release evidence exists: the database now fences the boot, so its seal can go.
    fn forget(&self, boot: &BootIdentity) {
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(boot);
        let mut starts = self.starts.lock().unwrap_or_else(PoisonError::into_inner);
        if starts.get(boot).is_some_and(|entry| entry.held == 0) {
            starts.remove(boot);
        }
    }

    /// Seals `boot` against new Start transfers; `true` while one is still outstanding.
    fn seal(&self, boot: BootIdentity) -> bool {
        let mut starts = self.starts.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = starts.entry(boot).or_default();
        entry.sealed = true;
        entry.held > 0
    }

    /// The service-side sender drops on actor loss, release, session failure, or loss of the
    /// boot's guest link as the actor reports it over the control lane.
    fn connect(&self, boot: BootIdentity) -> LiveBoot {
        let (tx, rx) = watch::channel(());
        let (rpc, live) = (Arc::clone(&self.rpc), Arc::clone(&self.live));
        live.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(boot, tx);
        let scope = scope_for(boot.vm.vm_id, boot.boot_id);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(LOSS_POLL).await;
                let link = Arc::clone(&rpc);
                let up = tokio::task::spawn_blocking(move || {
                    let body = serde_json::to_vec(&boot).ok()?;
                    link.control(Verb::Reconcile, scope, body, LINK_POLL).ok()
                })
                .await
                .ok()
                .flatten()
                .is_some_and(|(verb, body)| verb == Verb::Observation && body == [1]);
                let mut map = live.lock().unwrap_or_else(PoisonError::into_inner);
                let closed = map.get(&boot).is_none_or(watch::Sender::is_closed);
                if closed || !up || !rpc.alive() {
                    map.remove(&boot);
                    return;
                }
            }
        });
        LiveBoot {
            identity: boot,
            guest_connected: rx,
        }
    }

    /// Seals the boot, then tries the service's own ledger first: an unused boot is released by
    /// cancelling its permission, with no dependency on the actor answering. While a Start
    /// transfer is still outstanding nothing is released (unconfirmed; the drain or the next
    /// sweep retries). A contradicted permission releases nothing and never reaches the actor.
    /// Only a boot the ledger did not cancel (reserved, no permission, or a transient failure)
    /// takes the unchanged actor path, whose evidence needs both the actor's `Released` and the
    /// ledger's closed record.
    async fn release(
        &self,
        boot: BootIdentity,
        force: bool,
        by: TokioInstant,
    ) -> Option<ReleaseEvidence> {
        if self.seal(boot) {
            return None;
        }
        match self.cancel_unreserved(boot, by).await {
            Unreserved::Released(ev) => return Some(ev),
            Unreserved::Contradicted => return None,
            Unreserved::NotCancelled => {}
        }
        let budget_ms = budget(by);
        let call = GuestCall::Release {
            boot,
            force,
            budget_ms,
        };
        let reply = self
            .call(
                call,
                scope_for(boot.vm.vm_id, boot.boot_id),
                Duration::from_millis(budget_ms),
            )
            .await;
        if matches!(reply, Some(GuestReply::Released)) {
            return self.released(boot);
        }
        None
    }

    /// A registered boot whose reservation never committed is released only by cancelling its
    /// unused permission in the service's own ledger, in a bounded slice of the budget on a
    /// blocking thread independent of the actor. A commit after that slice is refused by the
    /// ledger's own deadline guard, and a later sweep re-reads the durable state. A slice that
    /// runs out reads nothing conclusive: it is `NotCancelled`, never `Contradicted`.
    async fn cancel_unreserved(&self, boot: BootIdentity, by: TokioInstant) -> Unreserved {
        let (Some(_), Some((_, ledger))) = (self.storage.get(), self.journal.get()) else {
            return Unreserved::NotCancelled;
        };
        let ledger = Arc::clone(ledger);
        let slice = LOCAL_CANCEL.min(by.saturating_duration_since(TokioInstant::now()) / 2);
        let cutoff = std::time::Instant::now() + slice;
        let local = tokio::task::spawn_blocking(move || ledger.cancel_unreserved(&boot, cutoff));
        match tokio::time::timeout(slice, local).await {
            Ok(Ok(LocalCancel::Cancelled)) => match ReleaseEvidence::verified(boot, true, true) {
                Some(ev) => {
                    self.forget(&boot);
                    Unreserved::Released(ev)
                }
                None => Unreserved::Contradicted,
            },
            Ok(Ok(LocalCancel::Contradicted)) => Unreserved::Contradicted,
            Ok(Ok(LocalCancel::NotCancelled) | Err(_)) | Err(_) => Unreserved::NotCancelled,
        }
    }
}

/// The local step of a release, before any actor call.
enum Unreserved {
    /// The ledger cancelled the boot's unused permission: release evidence, no actor call.
    Released(ReleaseEvidence),
    /// The ledger read a contradicted permission: no evidence and no actor call.
    Contradicted,
    /// Nothing cancelled and nothing contradicted: the unchanged actor path decides.
    NotCancelled,
}

impl LiveBackendPort for ActorBackendProxy {
    /// Unguarded Start is never a public transfer here.
    fn start(&self, _: BootIdentity, _: TokioInstant) -> BoxFuture<'_, Option<LiveBoot>> {
        Box::pin(async { None })
    }

    fn start_guarded(
        &self,
        boot: BootIdentity,
        by: TokioInstant,
        fence: DeliveryGuard,
    ) -> BoxFuture<'_, Guarded<Option<LiveBoot>>> {
        Box::pin(async move {
            let Some(hold) = StartHold::take(&self.starts, boot) else {
                return Guarded::Refused;
            };
            let Some(grant) = self.grant(&fence, boot, by, KIND_START) else {
                return Guarded::Refused;
            };
            let budget_ms = budget(by);
            let call = GuestCall::Start {
                boot,
                grant,
                budget_ms,
            };
            let scope = scope_for(boot.vm.vm_id, boot.boot_id);
            match self
                .call_held(call, scope, Duration::from_millis(budget_ms), Some(hold))
                .await
            {
                Some(GuestReply::Started) => Guarded::Delivered(Some(self.connect(boot))),
                _ => Guarded::Delivered(None),
            }
        })
    }

    fn readiness<'a>(
        &'a self,
        challenge: &'a ReadinessChallenge,
        by: TokioInstant,
    ) -> BoxFuture<'a, Option<ReadinessWitness>> {
        Box::pin(async move {
            let (boot, token) = (challenge.boot(), challenge.token());
            let budget_ms = budget(by);
            let call = GuestCall::Ready {
                boot,
                token,
                budget_ms,
            };
            let reply = self.call(
                call,
                scope_for(boot.vm.vm_id, boot.boot_id),
                Duration::from_millis(budget_ms),
            );
            let GuestReply::Ready(frame) = reply.await? else {
                return None;
            };
            (frame.len() <= 2 * READY_FRAME_MAX).then_some(())?;
            let witness = challenge.verify(&hex::decode(frame).ok()?)?;
            self.journal.get()?.1.running(&boot).then_some(witness)
        })
    }

    fn graceful_stop(&self, _: BootIdentity, _: TokioInstant) -> BoxFuture<'_, GracefulStop> {
        Box::pin(async { GracefulStop::NeedsReap })
    }

    fn graceful_stop_guarded(
        &self,
        boot: BootIdentity,
        by: TokioInstant,
        fence: DeliveryGuard,
    ) -> BoxFuture<'_, Guarded<GracefulStop>> {
        Box::pin(async move {
            let Some(grant) = self.grant(&fence, boot, by, KIND_STOP) else {
                return Guarded::Refused;
            };
            let budget_ms = budget(by);
            let call = GuestCall::Stop {
                boot,
                grant,
                budget_ms,
            };
            let scope = scope_for(boot.vm.vm_id, boot.boot_id);
            match self
                .call(call, scope, Duration::from_millis(budget_ms))
                .await
            {
                Some(GuestReply::Stopped(true)) => Guarded::Delivered(
                    self.released(boot)
                        .map_or(GracefulStop::NeedsReap, GracefulStop::Released),
                ),
                _ => Guarded::Delivered(GracefulStop::NeedsReap),
            }
        })
    }

    fn force_reap(
        &self,
        boot: BootIdentity,
        by: TokioInstant,
    ) -> BoxFuture<'_, Option<ReleaseEvidence>> {
        Box::pin(self.release(boot, true, by))
    }

    fn recover(
        &self,
        boot: BootIdentity,
        by: TokioInstant,
    ) -> BoxFuture<'_, Option<ReleaseEvidence>> {
        Box::pin(self.release(boot, false, by))
    }

    fn dispose(
        &self,
        offline: OfflineTestVm,
        by: TokioInstant,
    ) -> BoxFuture<'_, Option<StorageRelease>> {
        Box::pin(async move {
            let budget_ms = budget(by);
            let vm = offline.vm();
            let call = GuestCall::Dispose { offline, budget_ms };
            let reply = self.call(
                call,
                scope_for(vm.vm_id, vm.claim),
                Duration::from_millis(budget_ms),
            );
            let GuestReply::Disposed = reply.await? else {
                return None;
            };
            let (gone, settled) = self
                .storage
                .get()
                .map_or((false, false), |s| s.settled(&offline));
            StorageRelease::verified(vm, gone, settled)
        })
    }
}
