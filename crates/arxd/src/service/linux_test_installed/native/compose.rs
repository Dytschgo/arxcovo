//! Staged TEST composition. P0 qualifies storage, P1 binds its writer, P2 accepts the
//! authenticated actor, and the dual-proof join (D2-2 PR D) spends the issuer-ready proof
//! with P3: the B2 service witness, the attested ledger and journal server, the custody
//! qualifier and a refreshed admission witness, all before any slot, qualifier, grant
//! registry, heartbeat, route journal or session publication. Production launch stays
//! closed by `require_actor_launch()` first, and TEST publication stays independently
//! closed ([`PUBLICATION_CLOSED`]). Linux paths are **unverified on real hardware**.
#![forbid(unsafe_code)]

use super::{
    super::{
        authority::{
            ActorRoute, DeploymentNow, Joined, OwnedResponder, RouteConfig, Witnessed, with_cleanup,
        },
        clock::{KernelClock, PairedClock},
        grants::{self, GrantKind, GrantRegistry},
        peer::registered::PairAuthority,
        release_store,
        runtime::InstalledTestEffects,
        witness::{self, DeploymentFacts, Phase, WitnessSources},
    },
    ActorSession, InstalledClock, NativeInstalledEffects, QualifierCustody, QualifierInputs,
    SessionParts, VmController,
    actor_slot::ActorSlot,
    deployment::{StagedDeployment, profile_pins, qualify_storage},
};
use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    service::{
        launch::{LaunchPins, issuer_ready::PUBLICATION_CLOSED},
        layout::Layout,
        linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment,
        native::{PrivateStage, read_private_stage},
        owner_agreement::installed_service_resolver,
        unix::bootstrap::require_actor_launch,
    },
    vm::linux_installed::{
        ActorBackendProxy, ActorRpc, GrantIssuer, JournalServer, LeafRegistry, LedgerView,
        LiveAuthorization, ServiceLedger, guest_journal_server,
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use std::{
    path::Path,
    sync::{
        Arc, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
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
        controller: &VmController<InstalledClock>,
        opening_stop: &Arc<AtomicBool>,
    ) -> Result<ActorRoute> {
        let state = effects
            .qualifier_dir
            .parent()
            .context("installation state directory")?;
        let (mut route, boot, mut pair) =
            bind_actor_route(Path::new(RUN_BASE), state, &effects.clock, || {
                let d = self.deployment.current(None)?;
                let pair = registered_pair(&d.launch)?;
                Ok((self.route_config(effects)?, pair))
            })?;
        let deployment = || -> Result<DeploymentNow> {
            let d = self.deployment.current(None)?;
            Ok((d.writer_epoch, d.policy_generation, d.workload_policy))
        };
        let live = match pair.live_authorization() {
            Ok(live) => live,
            Err(error) => {
                let cleanup = pair.retire().and(route.retire());
                return Err(with_cleanup(error, cleanup));
            }
        };
        let inputs = P3Inputs {
            effects,
            controller,
            custody: Arc::clone(self.deployment.custody()),
            live,
            boot,
        };
        // Provisional P2 publication over the registered pair, Phase 2 (`issuer-ready`,
        // records 10–11) over its retained registration channel, then the dual-proof join:
        // the proof is spent only with the B2 witness and P3 of the same session.
        let joined = route.accept_registered(
            OwnedResponder,
            pair,
            &deployment,
            opening_stop,
            |mut provisional| {
                let ready = route.issuer_ready(&mut provisional, &deployment, opening_stop)?;
                route.join(provisional, ready, &deployment, opening_stop, |session| {
                    Witnessed::of(session, inputs.prove(session)?)
                })
            },
        );
        let published = joined.and_then(|Joined { session, witness }| {
            publish(publication_gate, (session, witness), |session, p3| {
                self.steps(effects, session, p3)
            })
        });
        match published {
            Ok(()) => Ok(route),
            Err(error) => {
                let listener = route
                    .retire()
                    .context("listener cleanup incomplete after actor refusal");
                Err(with_cleanup(error, listener))
            }
        }
    }

    /// The publication steps of one joined session, in order, each with its undo. The
    /// route journal and the session parts are bound last.
    fn steps<'a>(
        &'a self,
        effects: &'a NativeInstalledEffects,
        session: Arc<ActorSession<'static>>,
        p3: P3,
    ) -> Result<Vec<Step<'a>>> {
        ensure!(
            effects.session.get().is_none() && !self.slot.is_bound(),
            "actor route already bound"
        );
        let grants = Arc::new(GrantRegistry::new(session.epoch()).context("grant epoch")?);
        let stop = Arc::new(AtomicBool::new(false));
        let P3 { journal, qualifier } = p3;
        let parts: SessionParts = (Arc::clone(&session), Arc::clone(&grants), Arc::clone(&stop));
        let (heartbeat, halt) = ((Arc::clone(&grants), Arc::clone(&stop)), Arc::clone(&stop));
        let (slotted, closing) = (Arc::clone(&session), Arc::clone(&session));
        Ok(vec![
            Step::new(
                move || {
                    *effects
                        .qualifier
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = Some(qualifier);
                    Ok(())
                },
                move || {
                    effects
                        .qualifier
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .take();
                },
            ),
            Step::new(
                move || session.spawn_heartbeat(heartbeat.0, heartbeat.1),
                move || {
                    halt.store(true, Ordering::SeqCst);
                    grants.close();
                },
            ),
            // A slot that held a refused session keeps only that closed session: it can
            // never be rebound and every call through it refuses.
            Step::new(move || self.slot.bind(slotted), move || closing.close()),
            Step::new(move || effects.live.bind_route_journal(journal), || {}),
            Step::new(
                move || {
                    effects
                        .session
                        .set(parts)
                        .map_err(|_| anyhow!("actor route already bound"))
                },
                || {},
            ),
        ])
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

/// P3 of one joined session: the attested ledger's journal server and the custody
/// qualifier (its inputs bound). Nothing in it is published yet.
struct P3 {
    journal: (Arc<dyn JournalServer>, Arc<dyn LedgerView>),
    qualifier: Arc<dyn QualifierCustody>,
}

/// What P3 needs besides the assembled session.
struct P3Inputs<'a> {
    effects: &'a NativeInstalledEffects,
    controller: &'a VmController<InstalledClock>,
    custody: Arc<crate::vm::linux_storage::native::installed::InstalledStorageCustody>,
    live: Arc<dyn LiveAuthorization>,
    boot: [u8; 16],
}

impl P3Inputs<'_> {
    /// `attest_accepted` (inside the attested ledger, with the matching nonzero P1 writer
    /// epoch before any grant or ledger), the journal server over that ledger, the custody
    /// qualifier and its inputs, then a freshly acquired admission witness must still hold.
    /// The actor slot is still unbound, so this invokes no actor RPC and runs no
    /// qualification.
    fn prove(self, session: &ActorSession) -> Result<P3> {
        let ledger = ServiceLedger::attested(
            session,
            self.controller.share_native_store(),
            &self.custody,
            self.live,
        )?;
        let leaves = Arc::new(LeafRegistry::new(session.actor_pid()));
        let journal = guest_journal_server(session.invocation(), self.boot, Some(ledger), leaves);
        let qualifier = self.custody.qualifier(&self.effects.qualifier_dir)?;
        let _bound = QualifierInputs::from_custody(Arc::clone(&qualifier));
        self.effects.acquire(Phase::Admission, None)?;
        Ok(P3 { journal, qualifier })
    }
}

/// TEST publication stays closed, independently of the production launch gate, until the
/// Step 5 shipping credential-history and deployment checks exist.
fn publication_gate() -> Result<()> {
    Err(anyhow!(PUBLICATION_CLOSED))
}

/// One reversible publication step: its undo runs only if its own `apply` succeeded.
struct Step<'a> {
    apply: Box<dyn FnOnce() -> Result<()> + 'a>,
    undo: Box<dyn FnOnce() + 'a>,
}

impl<'a> Step<'a> {
    fn new(apply: impl FnOnce() -> Result<()> + 'a, undo: impl FnOnce() + 'a) -> Self {
        Self {
            apply: Box::new(apply),
            undo: Box::new(undo),
        }
    }
}

/// A joined session a refused publication closes (which retires its registered pair).
trait Closing {
    fn close(&self);
}

impl Closing for ActorSession<'_> {
    fn close(&self) {
        Self::close(self);
    }
}

/// Publishes one joined session atomically: the gate first, then each step in order. Any
/// refusal undoes every completed step in reverse and closes the session.
fn publish<'a, S: Closing, T>(
    gate: impl FnOnce() -> Result<()>,
    (session, witness): (S, T),
    steps: impl FnOnce(Arc<S>, T) -> Result<Vec<Step<'a>>>,
) -> Result<()> {
    let session = Arc::new(session);
    let applied = gate()
        .and_then(|()| steps(Arc::clone(&session), witness))
        .and_then(apply_all);
    if applied.is_err() {
        session.close();
    }
    applied
}

fn apply_all(steps: Vec<Step<'_>>) -> Result<()> {
    let mut done: Vec<Box<dyn FnOnce() + '_>> = Vec::with_capacity(steps.len());
    for Step { apply, undo } in steps {
        if let Err(error) = apply() {
            for undo in done.into_iter().rev() {
                undo();
            }
            return Err(error);
        }
        done.push(undo);
    }
    Ok(())
}

/// The registered M1 pair the route accepts. Stage v3 carries only the typed relative leaf,
/// which is never a cgroup path, prefix or peer identity. Only a completed C2 registration
/// (held leaf, birth pidfd and launch ID) is a pair; none qualifies until Step 3e replaces
/// the closed launch gate. Production launch is already closed ahead of this.
fn registered_pair(launch: &LaunchPins) -> Result<Box<dyn PairAuthority>> {
    ensure!(launch.coherent(), "stage launch tuple is incoherent");
    Err(anyhow!(
        "no registered M1 pair for {} until Step 3e",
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
            "no registered M1 pair for actor/process until Step 3e"
        );
        let mut wrong = launch;
        wrong.launch_closure[0] ^= 1;
        assert!(registered_pair(&wrong).is_err());
    }

    #[derive(Default)]
    struct Trace(std::sync::Mutex<Vec<&'static str>>);

    impl Trace {
        fn log(&self, entry: &'static str) {
            self.0.lock().unwrap().push(entry);
        }
    }

    impl Closing for Trace {
        fn close(&self) {
            self.log("close");
        }
    }

    /// Publication steps over `log`; step `fail` (1-based) refuses.
    fn steps(log: &Trace, fail: Option<usize>) -> Vec<Step<'_>> {
        let names = [
            ("qualifier", "unqualifier"),
            ("heartbeat", "halt"),
            ("slot", "slot closed"),
            ("journal", "-"),
        ];
        names
            .into_iter()
            .enumerate()
            .map(|(at, (apply, undo))| {
                Step::new(
                    move || {
                        log.log(apply);
                        ensure!(fail != Some(at + 1), "{apply} refused");
                        Ok(())
                    },
                    move || log.log(undo),
                )
            })
            .collect()
    }

    #[test]
    fn test_publication_stays_closed_and_publishes_nothing() {
        let log = Trace::default();
        let mut built = false;
        let error = publish(publication_gate, (Trace::default(), ()), |_, ()| {
            built = true;
            Ok(steps(&log, None))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), PUBLICATION_CLOSED);
        assert!(
            !built,
            "no publication step is built behind the closed gate"
        );
        assert!(log.0.lock().unwrap().is_empty());
    }

    #[test]
    fn a_refused_step_rolls_back_every_earlier_step_in_reverse_and_closes() {
        for fail in 1..=4 {
            let log = Trace::default();
            let error = publish(
                || Ok(()),
                (Trace::default(), ()),
                |_, ()| Ok(steps(&log, Some(fail))),
            )
            .unwrap_err();
            assert!(error.to_string().ends_with("refused"), "{error}");
            let applied = ["qualifier", "heartbeat", "slot", "journal"];
            let undone = ["unqualifier", "halt", "slot closed"];
            let mut expected: Vec<_> = applied[..fail].to_vec();
            expected.extend(undone[..fail - 1].iter().rev());
            assert_eq!(*log.0.lock().unwrap(), expected, "step {fail}");
        }
    }

    #[test]
    fn a_refused_publication_closes_the_joined_session() {
        struct Shared(Arc<Trace>);
        impl Closing for Shared {
            fn close(&self) {
                self.0.close();
            }
        }
        let seen = Arc::new(Trace::default());
        let log = Trace::default();
        publish(
            || Ok(()),
            (Shared(Arc::clone(&seen)), ()),
            |_, ()| Ok(steps(&log, Some(2))),
        )
        .unwrap_err();
        assert_eq!(*seen.0.lock().unwrap(), ["close"]);
        let ok = Arc::new(Trace::default());
        publish(
            || Ok(()),
            (Shared(Arc::clone(&ok)), ()),
            |_, ()| Ok(steps(&log, None)),
        )
        .unwrap();
        assert!(
            ok.0.lock().unwrap().is_empty(),
            "a published session stays open"
        );
    }
}
