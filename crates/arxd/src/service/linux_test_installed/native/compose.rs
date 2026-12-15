//! Staged TEST composition. P0 qualifies storage, P1 binds its writer, and P2
//! accepts the authenticated actor. Linux paths are **unverified on real hardware**.
#![forbid(unsafe_code)]

use super::{
    super::{
        authority::{ActorRoute, DeploymentNow, RouteConfig, with_cleanup},
        clock::{KernelClock, PairedClock},
        grants::{self, GrantKind, GrantRegistry},
        peer::registered::PairAuthority,
        release_store,
        runtime::InstalledTestEffects,
        witness::{self, DeploymentFacts, Phase, WitnessSources},
    },
    NativeInstalledEffects, SessionParts,
    actor_slot::ActorSlot,
    deployment::{StagedDeployment, profile_pins, qualify_storage},
};
use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    service::{
        launch::LaunchPins,
        layout::Layout,
        linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment,
        native::{PrivateStage, read_private_stage},
        owner_agreement::installed_service_resolver,
        unix::bootstrap::require_actor_launch,
    },
    vm::linux_installed::{
        ActorBackendProxy, ActorRpc, GrantIssuer, LeafRegistry, guest_journal_server,
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use std::{
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

const RUN_BASE: &str = "/run/arxcovo";

/// Guest Start/Stop wire grants, minted only from the armed release guards of the delivery
/// in progress on this thread; outside a guarded transfer it refuses.
struct ArmedIssuer;

impl GrantIssuer for ArmedIssuer {
    fn issue(&self, boot: &BootIdentity, kind: u8, by_mono_ms: u64) -> Option<[u8; 101]> {
        let kind = GrantKind::guest(kind)?;
        grants::issue_armed(boot.boot_id, kind, by_mono_ms).map(|grant| grant.wire())
    }
}

/// The authenticated stage of this invocation and boot; `None` when absent or unreadable.
fn current_stage(layout: &Layout) -> Option<PrivateStage> {
    let invocation = witness::service_invocation().ok()?;
    let boot = witness::host_boot_id().ok()?;
    let release = layout.state().join("linux-test");
    let spent = |nonce: &[u8; 32]| release_store::preparation_spent(&release, nonce);
    // Only a service whose release verified holds the live-agreement resolver.
    let resolver = installed_service_resolver()?;
    read_private_stage(layout, resolver, invocation, boot, &spent)
        .ok()
        .flatten()
}

fn same_peer(e: &ValidatedLinuxTestVmEnrollment, uid: u32, gid: u32, principal: &str) -> bool {
    e.uid() == uid && e.primary_gid() == gid && e.principal() == principal
}

/// Staged peer check after kernel credentials: the stage digest pinned at `ACK`, or `None`
/// (refused before `ACK`). Read-only; it opens no TEST directory, store or socket.
pub(crate) fn stage_peer(layout: &Layout, uid: u32, gid: u32, principal: &str) -> Option<[u8; 32]> {
    let stage = current_stage(layout)?;
    same_peer(stage.candidate(), uid, gid, principal).then(|| stage.digest())
}

/// Explicit staged qualify: composes only from the stage whose digest was pinned at `ACK`.
pub(crate) fn open_staged_effects(
    layout: &Layout,
    pinned: [u8; 32],
) -> Option<Arc<dyn InstalledTestEffects>> {
    let stage = current_stage(layout)?;
    if stage.digest() != pinned {
        return None;
    }
    compose(layout, stage).ok()
}

/// Startup with an enabled public selection: composes only when this invocation's stage
/// names exactly that enrollment; otherwise TEST starts closed.
pub(crate) fn open_native_effects(
    layout: &Layout,
    enrollment: Option<Arc<ValidatedLinuxTestVmEnrollment>>,
) -> Option<Arc<dyn InstalledTestEffects>> {
    let enrollment = enrollment?;
    let stage = current_stage(layout)?;
    let c = stage.candidate();
    let same = same_peer(
        c,
        enrollment.uid(),
        enrollment.primary_gid(),
        enrollment.principal(),
    ) && c.paths() == enrollment.paths();
    if !same {
        return None;
    }
    compose(layout, stage).ok()
}

fn compose(layout: &Layout, stage: PrivateStage) -> Result<Arc<dyn InstalledTestEffects>> {
    let enrollment = Arc::clone(stage.candidate());
    crate::service::unix::bootstrap::verify_closed_roster()?;
    let pins = profile_pins(&stage)?;
    let (_, anchor, runtime) = stage.storage_roles();
    let storage = qualify_storage((&pins, stage.custody_pins()), (anchor, runtime))
        .map_err(|closed| anyhow!("installed storage custody closed: {closed:?}"))?;
    let deployment = Arc::new(StagedDeployment::new(layout, stage, storage)?);
    let effects = NativeInstalledEffects::open(layout, enrollment, deployment)?;
    Ok(Arc::new(effects))
}

/// The stage deployment and actor slot shared by P0, P1 and P2.
pub(super) struct StagedRoute {
    pub(super) deployment: Arc<StagedDeployment>,
    slot: Arc<ActorSlot>,
}

impl NativeInstalledEffects {
    fn open(
        layout: &Layout,
        enrollment: Arc<ValidatedLinuxTestVmEnrollment>,
        deployment: Arc<StagedDeployment>,
    ) -> Result<Self> {
        let clock = Arc::new(PairedClock::open(Box::new(KernelClock))?);
        let slot = Arc::new(ActorSlot::default());
        let rpc: Arc<dyn ActorRpc> = slot.clone();
        let golden_generation = deployment.golden()?.1;
        let first = witness::acquire(
            Phase::Admission,
            &WitnessSources {
                clock: &clock,
                actor: &*rpc,
                enrollment: &enrollment,
                golden_generation,
                deployment: &*deployment,
            },
            None,
        )?;
        let live = Arc::new(ActorBackendProxy::pre_route(
            Arc::clone(&rpc),
            Arc::new(ArmedIssuer),
            Arc::clone(&clock),
        ));
        let facts: Arc<dyn DeploymentFacts> = deployment.clone();
        let mut effects = Self::with_parts((enrollment, clock, rpc), None, facts, live, first)?;
        effects.route = Some(StagedRoute { deployment, slot });
        effects.qualifier_dir = layout.state().join("linux-test-qualifier");
        Ok(effects)
    }
}

impl StagedRoute {
    pub(super) fn accept(
        &self,
        effects: &NativeInstalledEffects,
        opening_stop: &Arc<AtomicBool>,
    ) -> Result<(SessionParts, ActorRoute)> {
        let state = effects
            .qualifier_dir
            .parent()
            .context("installation state directory")?;
        let (mut route, boot, pair) =
            bind_actor_route(Path::new(RUN_BASE), state, &effects.clock, || {
                let d = self.deployment.current(None)?;
                let pair = registered_pair(&d.launch)?;
                Ok((self.route_config(effects)?, pair))
            })?;
        let deployment = || -> Result<DeploymentNow> {
            let d = self.deployment.current(None)?;
            Ok((d.writer_epoch, d.policy_generation, d.workload_policy))
        };
        // Provisional P2 publication over the registered pair, Phase 2 (`issuer-ready`,
        // records 10–11) over its retained registration channel, then the join, which needs
        // PR D's B2 service witness and always refuses in C5: nothing below runs in C5. The
        // refusal carries every cleanup outcome (responder, pair, listener).
        let joined = std::thread::scope(|scope| {
            route.accept_registered(scope, pair, &deployment, opening_stop, |mut provisional| {
                let ready = route.issuer_ready(&mut provisional, &deployment, opening_stop)?;
                provisional.join_readiness(ready)
            })
        });
        let session = match joined {
            Ok(session) => Arc::new(session),
            Err(error) => {
                let listener = route
                    .retire()
                    .context("listener cleanup incomplete after actor refusal");
                return Err(with_cleanup(error, listener));
            }
        };
        self.slot.bind(session.clone())?;
        let grants = Arc::new(GrantRegistry::new(session.epoch()).context("grant epoch")?);
        let stop = Arc::new(AtomicBool::new(false));
        // Step 3c-2 supplies the attested ledger. This server refuses every nested request.
        let leaves = Arc::new(LeafRegistry::new(session.actor_pid()));
        effects.live.bind_route_journal(guest_journal_server(
            session.invocation(),
            boot,
            None,
            leaves,
        ))?;
        session.spawn_heartbeat(Arc::clone(&grants), Arc::clone(&stop))?;
        Ok(((session, grants, stop), route))
    }

    fn route_config(&self, effects: &NativeInstalledEffects) -> Result<RouteConfig> {
        let d = self.deployment.current(None)?;
        ensure!(
            d.writer_epoch != [0; 16],
            "storage writer must bind before the actor route"
        );
        ensure!(effects.session.get().is_none(), "actor route already bound");
        let enrollment = &effects.enrollment;
        let (installation, _) = self.deployment.stage().host();
        let boot = witness::host_boot_id()?;
        Ok(RouteConfig {
            owner: (enrollment.uid(), enrollment.primary_gid()),
            installation,
            boot,
            principal: enrollment.principal().to_owned(),
            writer_epoch: d.writer_epoch,
            policy_generation: d.policy_generation,
            workload_policy: d.workload_policy,
            service_ids: (
                rustix::process::getuid().as_raw(),
                rustix::process::getgid().as_raw(),
            ),
        })
    }
}

/// The registered M1 pair the route accepts. Stage v3 carries only the typed relative leaf,
/// which is never a cgroup path, prefix or peer identity. Only a completed C2 registration
/// (held leaf, birth pidfd and launch ID) is a pair, and D2-2 C5 composes it; until then
/// none qualifies. Production launch is already closed ahead of this.
fn registered_pair(launch: &LaunchPins) -> Result<Box<dyn PairAuthority>> {
    ensure!(launch.coherent(), "stage launch tuple is incoherent");
    Err(anyhow!(
        "no registered M1 pair for {} until D2-2 C5",
        launch.actor_leaf.as_str()
    ))
}

/// The native route refuses a closed stock activation before looking up the staged route
/// configuration, the registered pair, or listener and installation lock names.
fn bind_actor_route<'c>(
    base: &Path,
    state: &Path,
    clock: &Arc<PairedClock>,
    config: impl FnOnce() -> Result<(RouteConfig, Box<dyn PairAuthority + 'c>)>,
) -> Result<(ActorRoute, [u8; 16], Box<dyn PairAuthority + 'c>)> {
    require_actor_launch()?;
    let (config, mut pair) = config()?;
    let boot = config.boot;
    match ActorRoute::bind(base, state, config, Arc::clone(clock)) {
        Ok(route) => Ok((route, boot, pair)),
        Err(error) => Err(with_cleanup(error, pair.retire())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::unix::bootstrap::LaunchClosed;
    use std::{
        fs,
        os::unix::{fs::MetadataExt, net::UnixListener},
    };

    #[test]
    fn stock_native_route_leaves_foreign_listener_intact_across_reopen() {
        let fixture = tempfile::tempdir().unwrap();
        let parent = fixture.path().join("installed/service");
        fs::create_dir_all(&parent).unwrap();
        let socket = parent.join("actor.sock");
        let foreign = UnixListener::bind(&socket).unwrap();
        let before = socket.symlink_metadata().unwrap();
        let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());

        for _ in 0..2 {
            let result = bind_actor_route(fixture.path(), fixture.path(), &clock, || {
                panic!("closed stock route read staged inputs or tried to bind")
            });
            let Err(error) = result else {
                panic!("stock route must refuse");
            };
            assert_eq!(error.downcast_ref::<LaunchClosed>(), Some(&LaunchClosed));
            let current = socket.symlink_metadata().unwrap();
            assert_eq!((current.dev(), current.ino()), (before.dev(), before.ino()));
            assert!(!fixture.path().join("actor-listeners.lock").exists());
        }
        drop(foreign);
    }

    #[test]
    fn stage_launch_tuple_is_never_a_registered_pair() {
        let launch = crate::service::linux_test_installed::witness::tests::launch_pins();
        let Err(error) = registered_pair(&launch) else {
            panic!("a stage tuple must never compose a registered pair");
        };
        assert_eq!(
            error.to_string(),
            "no registered M1 pair for actor/process until D2-2 C5"
        );
        let mut wrong = launch;
        wrong.launch_closure[0] ^= 1;
        assert!(registered_pair(&wrong).is_err());
    }
}
