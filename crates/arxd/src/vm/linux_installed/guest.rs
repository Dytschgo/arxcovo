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
#![forbid(unsafe_code)]

#[cfg(test)]
#[path = "tests/guest.rs"]
mod tests;

use super::{ActorChannel, ActorEnv, ActorRpc, JournalServer, effect_kind};
use crate::{
    mcp::vm::linux_test_run::{
        BootIdentity, DeliveryGuard, GracefulStop, Guarded, LiveBoot, OfflineTestVm,
        ReadinessChallenge, ReadinessWitness, ReleaseEvidence, StorageRelease, TestVmLiveBackend,
    },
    service::linux_test_installed::{
        clock::PairedClock,
        protocol::{Frame, Scope, Verb},
        runtime::{BoxFuture, LiveBackendPort},
    },
    vm::{
        Id,
        linux_test_admission::{
            Binding, HeldImmutable, Refusal, Result as AdmitResult, VerityRole,
            native::{FenceParts, GuestMedia, GuestMediaSource, UnavailableGuestProducers},
            owner_custody::InstalledIssuer,
        },
        linux_test_live::{
            LiveBackend,
            native::{
                EffectKind, NativeGuestCustody, PublicEffects, StopFenceRegistry, WriteFence,
            },
        },
    },
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    ffi::CString,
    fs::File,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio::{sync::watch, time::Instant as TokioInstant};

/// Extra allowance for the session round trip beyond the operation's own budget.
const SLACK: Duration = Duration::from_secs(2);
const LOSS_POLL: Duration = Duration::from_millis(250);
const KIND_START: u8 = 2;
const KIND_STOP: u8 = 3;

/// Service-side issuer of wire grants (`ARXG`, 101 bytes), registered under the release
/// guards inside `DeliveryFence::deliver`. `None` refuses the transfer.
pub(crate) trait GrantIssuer: Send + Sync {
    fn issue(&self, boot: &BootIdentity, kind: u8, by_mono_ms: u64) -> Option<[u8; 101]>;
}

/// F-3d production issuer: guest grants are minted only under the runtime's release guards
/// (F-3f), so every guarded Start and Stop refuses before any effect.
pub(crate) struct UnissuedGrants;

impl GrantIssuer for UnissuedGrants {
    fn issue(&self, _: &BootIdentity, _: u8, _: u64) -> Option<[u8; 101]> {
        None
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum GuestCall {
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
    const fn verb(&self) -> Verb {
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

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum GuestReply {
    Started,
    Ready(ReadinessWitness),
    Stopped(Option<ReleaseEvidence>),
    Released(ReleaseEvidence),
    Disposed(StorageRelease),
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

/// Service-side `LiveBackendPort` over the actor session. The one cached `Arc` is returned by
/// `NativeInstalledEffects::live_backend`; it holds no actor-side object.
pub(crate) struct ActorBackendProxy {
    rpc: Arc<dyn ActorRpc>,
    issuer: Arc<dyn GrantIssuer>,
    journal: Arc<dyn JournalServer>,
    clock: Arc<PairedClock>,
    live: Arc<Mutex<HashMap<BootIdentity, watch::Sender<()>>>>,
}

impl ActorBackendProxy {
    pub(crate) fn new(
        rpc: Arc<dyn ActorRpc>,
        issuer: Arc<dyn GrantIssuer>,
        journal: Arc<dyn JournalServer>,
        clock: Arc<PairedClock>,
    ) -> Self {
        Self {
            rpc,
            issuer,
            journal,
            clock,
            live: Arc::default(),
        }
    }

    async fn call(&self, call: GuestCall, scope: Scope, timeout: Duration) -> Option<GuestReply> {
        let (rpc, journal) = (Arc::clone(&self.rpc), Arc::clone(&self.journal));
        let body = serde_json::to_vec(&call).ok()?;
        let verb = call.verb();
        let joined = tokio::task::spawn_blocking(move || {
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

    fn forget(&self, boot: &BootIdentity) {
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(boot);
    }

    /// The service-side sender drops on actor loss, release or disconnect of the session.
    fn connect(&self, boot: BootIdentity) -> LiveBoot {
        let (tx, rx) = watch::channel(());
        let (rpc, live) = (Arc::clone(&self.rpc), Arc::clone(&self.live));
        live.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(boot, tx);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(LOSS_POLL).await;
                let mut map = live.lock().unwrap_or_else(PoisonError::into_inner);
                let closed = map.get(&boot).is_none_or(watch::Sender::is_closed);
                if closed || !rpc.alive() {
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

    async fn release(
        &self,
        boot: BootIdentity,
        force: bool,
        by: TokioInstant,
    ) -> Option<ReleaseEvidence> {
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
        let GuestReply::Released(ev) = reply? else {
            return None;
        };
        (ev.boot() == boot).then(|| self.forget(&boot))?;
        Some(ev)
    }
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
                .call(call, scope, Duration::from_millis(budget_ms))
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
            let GuestReply::Ready(w) = reply.await? else {
                return None;
            };
            let digest: [u8; 32] = Sha256::digest(token).into();
            (w.boot() == boot && w.challenge_digest() == digest).then_some(w)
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
                Some(GuestReply::Stopped(Some(ev))) if ev.boot() == boot => {
                    self.forget(&boot);
                    Guarded::Delivered(GracefulStop::Released(ev))
                }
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
            let GuestReply::Disposed(release) = reply.await? else {
                return None;
            };
            (release.vm() == vm).then_some(release)
        })
    }
}

/// Fails every media request: verity media and the enrolled launcher arrive with F-3e.
struct NoMedia;

impl GuestMediaSource for NoMedia {
    fn held_immutable(&self, _: &Binding, _: VerityRole) -> AdmitResult<(HeldImmutable, File)> {
        Err(Refusal::GateClosed)
    }
    fn birth_media(&self, _: &Binding) -> AdmitResult<GuestMedia> {
        Err(Refusal::GateClosed)
    }
    fn launcher(&self, _: &Binding) -> AdmitResult<(File, Vec<CString>)> {
        Err(Refusal::GateClosed)
    }
    fn dispose(&self, _: &OfflineTestVm) -> AdmitResult<bool> {
        Err(Refusal::GateClosed)
    }
}

/// The actor fence for a pushed wire grant: only a grant of exactly `kind` whose boot and
/// operation are this boot is accepted into `PublicEffects`; anything else is refused before
/// acceptance, so no fence is bound and the custody refuses every Go `sendmsg` and `cont`.
fn bind_fence(
    effects: &PublicEffects,
    boot: &BootIdentity,
    grant: &[u8],
    kind: EffectKind,
) -> Option<Arc<dyn WriteFence>> {
    let (granted_boot, operation): (Id, Id) = (
        grant.get(20..36)?.try_into().ok()?,
        grant.get(36..52)?.try_into().ok()?,
    );
    let matches = effect_kind(*grant.get(52)?).ok()? == kind
        && granted_boot == boot.boot_id
        && operation == boot.boot_id;
    (matches && effects.accept(grant)).then(|| effects.fence(boot, operation, kind))
}

/// Actor side: the one guest custody of this actor session.
pub(super) struct ActorGuest {
    backend: LiveBackend<NativeGuestCustody>,
    fences: StopFenceRegistry,
    effects: PublicEffects,
    boots: HashMap<BootIdentity, watch::Receiver<()>>,
}

impl ActorGuest {
    /// Must run inside the Tokio runtime that drives QMP for this custody.
    pub(super) fn open(
        issuer: Arc<InstalledIssuer>,
        channel: ActorChannel,
        env: &ActorEnv,
        effects: PublicEffects,
    ) -> Result<Self> {
        let journal = Arc::new(super::journal::ActorJournalProxy::new(
            channel,
            env.invocation,
        ));
        let parts = FenceParts {
            issuer,
            journal,
            producers: Arc::new(UnavailableGuestProducers),
            installation: env.installation,
            principal: env.principal.clone(),
        };
        let (custody, fences) = NativeGuestCustody::open(parts, Arc::new(NoMedia))
            .map_err(|r| anyhow::anyhow!("guest custody refused: {r:?}"))?;
        Ok(Self {
            backend: LiveBackend::new(custody)?,
            fences,
            effects,
            boots: HashMap::new(),
        })
    }

    pub(super) fn handle(
        &mut self,
        frame: &Frame,
        runtime: &tokio::runtime::Runtime,
    ) -> Option<(Verb, Vec<u8>)> {
        let call: GuestCall = serde_json::from_slice(&frame.body).ok()?;
        (call.verb() == frame.verb).then_some(())?;
        let reply = runtime.block_on(self.dispatch(call))?;
        Some((Verb::Status, serde_json::to_vec(&reply).ok()?))
    }

    async fn dispatch(&mut self, call: GuestCall) -> Option<GuestReply> {
        let by = |ms: u64| TokioInstant::now() + Duration::from_millis(ms);
        match call {
            GuestCall::Start {
                boot,
                grant,
                budget_ms,
            } => {
                let fence = bind_fence(&self.effects, &boot, &grant, EffectKind::Start)?;
                self.fences.bind_start(boot, fence).ok()?;
                let live = self.backend.start(boot, by(budget_ms)).await?;
                (live.identity == boot).then_some(())?;
                self.boots.insert(boot, live.guest_connected);
                Some(GuestReply::Started)
            }
            GuestCall::Ready {
                boot,
                token,
                budget_ms,
            } => {
                let challenge = ReadinessChallenge::remote(boot, token);
                self.backend
                    .readiness(&challenge, by(budget_ms))
                    .await
                    .map(GuestReply::Ready)
            }
            GuestCall::Stop {
                boot,
                grant,
                budget_ms,
            } => {
                let fence = bind_fence(&self.effects, &boot, &grant, EffectKind::Stop)?;
                self.fences.bind(boot, fence).ok()?;
                let stopped = match self.backend.graceful_stop(boot, by(budget_ms)).await {
                    GracefulStop::Released(ev) => Some(ev),
                    GracefulStop::NeedsReap => None,
                };
                Some(GuestReply::Stopped(stopped))
            }
            GuestCall::Release {
                boot,
                force,
                budget_ms,
            } => {
                let ev = if force {
                    self.backend.force_reap(boot, by(budget_ms)).await
                } else {
                    self.backend.recover(boot, by(budget_ms)).await
                }?;
                self.boots.remove(&boot);
                Some(GuestReply::Released(ev))
            }
            GuestCall::Dispose { offline, budget_ms } => self
                .backend
                .dispose(offline, by(budget_ms))
                .await
                .map(GuestReply::Disposed),
        }
    }
}
