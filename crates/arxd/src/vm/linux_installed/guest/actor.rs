//! Actor side of the guest route: the one `NativeGuestCustody` of an actor session (the sole
//! non-test constructor of `NativeLinuxFence`), the A1 start/stop fence binding for pushed wire
//! grants, and the guest link table polled over the control lane. Replies are dispositions only.
#![forbid(unsafe_code)]

use super::{GuestCall, GuestReply, READY_FRAME_MAX};
use crate::{
    mcp::vm::linux_test_run::{
        BootIdentity, GracefulStop, OfflineTestVm, ReadinessChallenge, TestVmLiveBackend,
    },
    service::linux_test_installed::protocol::{Frame, Verb},
    vm::{
        Id,
        linux_installed::{
            ActorChannel, ActorEnv, GuestLinks, effect_kind, journal::ActorJournalProxy,
            kernel::ActorCgroup, producers::ActorGuestProducers,
        },
        linux_test_admission::{
            Binding, HeldImmutable, Refusal, Result as AdmitResult, VerityRole,
            native::{
                FenceParts, GuestMedia, GuestMediaSource, GuestProducers, UnavailableGuestProducers,
            },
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
use anyhow::Result;
use std::{
    ffi::CString,
    fs::File,
    sync::{Arc, PoisonError},
    time::Duration,
};
use tokio::{sync::watch, time::Instant as TokioInstant};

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
pub(super) fn bind_fence(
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
pub(in crate::vm::linux_installed) struct ActorGuest {
    backend: LiveBackend<NativeGuestCustody>,
    fences: StopFenceRegistry,
    effects: PublicEffects,
    links: GuestLinks,
}

impl ActorGuest {
    /// Must run inside the Tokio runtime that drives QMP for this custody.
    /// The actor-local producers (clock, child, cgroup root, watchdog) are real over the held
    /// hierarchy; the service-record producers are the F-3f seam and refuse until composed.
    pub(in crate::vm::linux_installed) fn open(
        issuer: Arc<InstalledIssuer>,
        channel: ActorChannel,
        env: &ActorEnv,
        (effects, links, cgroup): (PublicEffects, GuestLinks, Option<Arc<ActorCgroup>>),
    ) -> Result<Self> {
        let journal = Arc::new(ActorJournalProxy::new(
            channel,
            env.invocation,
            cgroup.clone(),
        ));
        let producers: Arc<dyn GuestProducers> = match cgroup {
            Some(cgroup) => Arc::new(ActorGuestProducers::new(
                Arc::clone(&env.clock),
                cgroup,
                Arc::new(UnavailableGuestProducers),
            )),
            None => Arc::new(UnavailableGuestProducers),
        };
        let parts = FenceParts {
            issuer,
            journal,
            producers,
            installation: env.installation,
            principal: env.principal.clone(),
        };
        let (custody, fences) = NativeGuestCustody::open(parts, Arc::new(NoMedia))
            .map_err(|r| anyhow::anyhow!("guest custody refused: {r:?}"))?;
        Ok(Self {
            backend: LiveBackend::new(custody)?,
            fences,
            effects,
            links,
        })
    }

    /// Publishes (or retires) a boot's guest link for control-lane polls.
    fn link(&self, boot: BootIdentity, link: Option<watch::Receiver<()>>) {
        let mut links = self.links.lock().unwrap_or_else(PoisonError::into_inner);
        match link {
            Some(rx) => links.insert(boot, rx),
            None => links.remove(&boot),
        };
    }

    pub(in crate::vm::linux_installed) fn handle(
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
                self.link(boot, Some(live.guest_connected));
                Some(GuestReply::Started)
            }
            GuestCall::Ready {
                boot,
                token,
                budget_ms,
            } => {
                let challenge = ReadinessChallenge::remote(boot, token);
                let (_, frame) = self
                    .backend
                    .readiness_frame(&challenge, by(budget_ms))
                    .await?;
                (frame.len() <= READY_FRAME_MAX).then(|| GuestReply::Ready(hex::encode(frame)))
            }
            GuestCall::Stop {
                boot,
                grant,
                budget_ms,
            } => {
                let fence = bind_fence(&self.effects, &boot, &grant, EffectKind::Stop)?;
                self.fences
                    .bind(boot, fence, by(budget_ms).into_std())
                    .ok()?;
                let stopped = matches!(
                    self.backend.graceful_stop(boot, by(budget_ms)).await,
                    GracefulStop::Released(_)
                );
                if stopped {
                    self.link(boot, None);
                }
                Some(GuestReply::Stopped(stopped))
            }
            GuestCall::Release {
                boot,
                force,
                budget_ms,
            } => {
                if force {
                    self.backend.force_reap(boot, by(budget_ms)).await
                } else {
                    self.backend.recover(boot, by(budget_ms)).await
                }?;
                self.link(boot, None);
                Some(GuestReply::Released)
            }
            GuestCall::Dispose { offline, budget_ms } => self
                .backend
                .dispose(offline, by(budget_ms))
                .await
                .map(|_| GuestReply::Disposed),
        }
    }
}
