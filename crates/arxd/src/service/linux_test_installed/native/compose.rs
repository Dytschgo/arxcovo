//! Staged TEST composition. P0 qualifies storage, P1 binds its writer, P2 accepts the
//! authenticated actor, and the dual-proof join (D2-2 PR D) spends the issuer-ready proof
//! with P3: the B2 service witness, the attested ledger and journal server, the custody
//! qualifier and a refreshed admission witness, all before any slot, qualifier, grant
//! registry, heartbeat, route journal or session publication. The shipping record gates
//! publication after P3. Linux paths are **unverified on real hardware**.
#![forbid(unsafe_code)]

use super::{
    super::{
        authority::{
            ActorRoute, DeploymentNow, Joined, OwnedResponder, RouteConfig, Witnessed, both,
            with_cleanup,
        },
        clock::{KernelClock, PairedClock},
        grants::{self, GrantKind, GrantRegistry},
        launch::{self, LivePair, Placement},
        peer::registered::PairAuthority,
        release_store,
        runtime::InstalledTestEffects,
        shipping_record,
        witness::{self, DeploymentFacts, Phase, WitnessSources},
    },
    ActorSession, InstalledClock, LiveWitnesses, NativeInstalledEffects, QualifierHandle,
    SessionParts, VmController,
    actor_slot::ActorSlot,
    deployment::{StagedDeployment, profile_pins, qualify_storage},
};
use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    service::{
        guest_bus::Activity,
        launch::{
            LaunchPins,
            issuer_ready::{JoinExpired, PUBLICATION_CLOSED},
        },
        layout::Layout,
        linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment,
        native::{PrivateStage, read_private_stage},
        owner_agreement::installed_service_resolver,
        owner_cli::linux_test::QualifyEvidence,
        trace_marker,
        unix::bootstrap::require_actor_launch,
    },
    vm::{
        linux_installed::{
            ActorBackendProxy, ActorRpc, GrantIssuer, JournalServer, LeafRegistry, LedgerView,
            LiveAuthorization, Recovery, ServiceLedger, guest_journal_server, recover_installed,
        },
        linux_storage::native::installed::InstalledStorageCustody,
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

const RUN_BASE: &str = "/run/arxcovo";

/// Guest Start/Stop wire grants, minted only from the armed release guards of the delivery
/// in progress on this thread; outside a guarded transfer it refuses.
struct ArmedIssuer;

struct GuestRelease(std::sync::Weak<std::sync::Mutex<Option<SessionParts>>>);

impl LiveAuthorization for GuestRelease {
    fn authorize(&self, until: Instant, apply: &mut dyn FnMut()) -> bool {
        self.authorize_guest(until, None, apply)
    }

    fn authorize_guest(
        &self,
        until: Instant,
        grant: Option<([u8; 16], u8, &[u8])>,
        apply: &mut dyn FnMut(),
    ) -> bool {
        let Some(session) = self.0.upgrade() else {
            return false;
        };
        let Some(registry) = session.lock().ok().and_then(|parts| {
            let (_, registry, stop) = parts.as_ref()?;
            (!stop.load(Ordering::SeqCst)).then(|| registry.clone())
        }) else {
            return false;
        };
        registry
            .runtime
            .get()
            .and_then(std::sync::Weak::upgrade)
            .is_some_and(|runtime| runtime.authorize_guest(until, grant, apply))
    }
}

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
    let (activity, storage) = activate_storage(
        || Activity::service(enrollment.uid(), &stage.publisher_pins().agents),
        Activity::idle,
        || qualify_storage((&pins, stage.custody_pins()), (anchor, runtime)),
        launch::close_launch_slot,
    )?;
    let deployment = Arc::new(StagedDeployment::new(layout, stage, activity, storage)?);
    let effects = NativeInstalledEffects::open(layout, enrollment, deployment)?;
    Ok(Arc::new(effects))
}

/// The service keeps sampling across refused opens. Leave the one-use P0 connection
/// and launch slot intact for a retry with fresh stage pins once idle matures.
fn activate_storage<A, T>(
    watch: impl FnOnce() -> std::io::Result<A>,
    idle: impl FnOnce(&A) -> Option<bool>,
    qualify: impl FnOnce() -> Result<T, crate::vm::linux_storage::native::installed::Closed>,
    close_launch: impl FnOnce() -> bool,
) -> Result<(A, T)> {
    let activity = watch()?;
    ensure!(
        idle(&activity) == Some(true),
        "owner inactivity not established"
    );
    let storage = qualify().map_err(|closed| {
        // An actual P0 failure still permanently spends this invocation's slot.
        let _ = close_launch();
        anyhow!("installed storage custody closed: {closed:?}")
    })?;
    Ok((activity, storage))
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
        scope: &super::InstalledScope,
        opening_stop: &Arc<AtomicBool>,
    ) -> Result<()> {
        let state = effects
            .qualifier_dir
            .parent()
            .context("installation state directory")?;
        let directories = self.deployment.custody().guest_directories()?;
        let (mut route, boot, mut pair) =
            bind_actor_route(Path::new(RUN_BASE), state, &effects.clock, || {
                let d = self.deployment.current(None)?;
                Ok((self.route_config(effects)?, d.launch))
            })?;
        let deployment = || -> Result<DeploymentNow> {
            let d = self.deployment.current(None)?;
            Ok((d.writer_epoch, d.policy_generation, d.workload_policy))
        };
        let live = match pair.live_authorization() {
            Ok(live) => live,
            Err(error) => {
                let cleanup = both(pair.retire(), route.retire());
                return Err(with_cleanup(error, cleanup));
            }
        };
        let inputs = P3Inputs {
            effects,
            controller,
            custody: Arc::clone(self.deployment.custody()),
            guest: crate::vm::linux_installed::GuestInputs {
                export: Some(self.deployment.export.clone()),
                scope: scope.clone(),
                clock: effects.clock.clone(),
                profile: self.deployment.stage().guest_profile(),
                directories: directories.into(),
            },
            qualifier: self.deployment.stage().qualifier_pins(),
            live: Arc::clone(&live),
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
        let joined = joined.map_err(|error| with_cleanup(join_failure(error), route.retire()))?;
        // ADR 0100 X06 contract 4: installed P3 qualifier recovery after the issuer-ready
        // acknowledgment and before TEST publication, tool registration and dispatch.
        let recovery = joined
            .session
            .supervise(live)
            .and_then(|()| recover_qualifier(effects, self.deployment.custody(), &joined))
            .map_err(|error| {
                with_cleanup(error, both(joined.session.close_checked(), route.retire()))
            })?;
        let actor_pid = joined.session.actor_pid();
        let custody = route.listener_custody();
        publish(
            effects,
            &self.slot,
            route,
            joined,
            |refusal| {
                ensure!(!opening_stop.load(Ordering::SeqCst), "opening stopped");
                let directory = self.deployment.stage_directory()?;
                // P3 joined: the shipping trace's `p3` success edge, immediately before the
                // shipping publication gate. The pins are the ones the gate verifies.
                let stage = self.deployment.stage();
                let (workload, network, hierarchy) = stage.policy();
                trace_marker::arxcovo_trace_p3(
                    &actor_pid,
                    &stage.launch().launch_closure,
                    &workload,
                    &network,
                    &hierarchy,
                    &stage.host().1,
                );
                publication_gate(
                    shipping_record::verify_installed(directory, self.deployment.stage()),
                    refusal,
                )?;
                ensure!(!opening_stop.load(Ordering::SeqCst), "opening stopped");
                Ok(())
            },
            |parts| {
                heartbeat(parts)?;
                publication_after_heartbeat(parts, &recovery, opening_stop)
            },
        )?;
        // Only the completely published P3 generation can own this third name.
        // A refused bind leaves TEST without a usable evidence source.
        let socket = custody
            .lock()
            .map_err(|_| anyhow!("listener custody"))?
            .bind_export()?;
        self.deployment.export.open(socket)
    }

    fn route_config(&self, effects: &NativeInstalledEffects) -> Result<RouteConfig> {
        let d = self.deployment.current(None)?;
        ensure!(
            d.writer_epoch != [0; 16],
            "storage writer must bind before the actor route"
        );
        ensure!(
            effects
                .session
                .lock()
                .map_err(|_| anyhow!("actor session lock"))?
                .is_none(),
            "actor route already bound"
        );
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

/// Installed P3 qualifier recovery over the joined session (ADR 0100 X06 contract 4): replay
/// the open attempt, settle terminal anchors, run housekeeping and require that no `issued`
/// anchor row remains, within the qualify budget. Any failure keeps TEST closed.
fn recover_qualifier(
    effects: &NativeInstalledEffects,
    custody: &InstalledStorageCustody,
    joined: &Joined<'static, P3>,
) -> Result<Recovery> {
    let cutoff = effects.qualify_cutoff();
    recover_installed(
        &*joined.session,
        &effects.qualifier_dir,
        cutoff,
        &joined.witness.qualifier,
        &|| custody.qualifier_anchor_outstanding(),
    )
}

/// P3 of one joined session: the attested ledger's journal server and the custody
/// qualifier and the refreshed admission sample. Nothing in it is published yet.
struct P3 {
    admission: LiveWitnesses,
    journal: (Arc<dyn JournalServer>, Arc<dyn LedgerView>),
    qualifier: QualifierHandle,
}

/// What P3 needs besides the assembled session.
struct P3Inputs<'a> {
    effects: &'a NativeInstalledEffects,
    controller: &'a VmController<InstalledClock>,
    custody: Arc<crate::vm::linux_storage::native::installed::InstalledStorageCustody>,
    live: Arc<dyn LiveAuthorization>,
    guest: crate::vm::linux_installed::GuestInputs,
    /// The staged QEMU, SeaBIOS and bootstrap pins, closure, distribution, generation and
    /// budget the custody qualifier holds.
    qualifier: crate::vm::linux_storage::native::installed::QualifierPins,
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
            Arc::new(GuestRelease(Arc::downgrade(&self.effects.session))),
            self.guest,
        )?;
        let leaves = Arc::new(LeafRegistry::new(session.actor_pid()));
        let journal = guest_journal_server(session.invocation(), self.boot, Some(ledger), leaves);
        let qualifier = self
            .custody
            .qualifier(&self.effects.qualifier_dir, self.qualifier)?;
        P3::refresh(self.effects, journal, qualifier)
    }
}

fn join_failure(error: anyhow::Error) -> anyhow::Error {
    let evidence = if error.is::<JoinExpired>() {
        QualifyEvidence::JoinExpired {}
    } else {
        QualifyEvidence::JoinFailed {}
    };
    error.context(evidence)
}

/// Tag only the shipping verifier's refusal, never cancellation or a later bind failure.
fn publication_gate(verified: Result<()>, refusal: QualifyEvidence) -> Result<()> {
    verified.context(refusal).context(PUBLICATION_CLOSED)
}

impl P3 {
    fn refresh(
        effects: &NativeInstalledEffects,
        journal: (Arc<dyn JournalServer>, Arc<dyn LedgerView>),
        qualifier: QualifierHandle,
    ) -> Result<Self> {
        let admission = effects.acquire(Phase::Admission, None)?;
        ensure!(
            admission.writer_identity != [0; 32],
            "P3 writer identity missing"
        );
        Ok(Self {
            admission,
            journal,
            qualifier,
        })
    }
}

/// Keep the listener local until the gate, all locks and heartbeat startup succeed.
/// Every refusal retires both the joined pair and the listener, reporting both outcomes.
fn publish<G>(
    effects: &NativeInstalledEffects,
    slot: &ActorSlot,
    route: ActorRoute,
    joined: Joined<'static, P3>,
    gate: impl FnOnce(QualifyEvidence) -> Result<()>,
    start: impl FnOnce(&SessionParts) -> Result<G>,
) -> Result<()> {
    let ms = |elapsed: std::time::Duration| u16::try_from(elapsed.as_millis()).unwrap_or(u16::MAX);
    let refusal = QualifyEvidence::PublicationGateRefused {
        provisional_to_p3_ms: ms(joined.provisional_to_p3),
        issuer_ready_to_p3_ms: ms(joined.issuer_ready_to_p3),
        join_to_p3_ms: ms(joined.join_to_p3),
    };
    let session = joined.session;
    let mut route = Some(route);
    let result = gate(refusal).and_then(|()| {
        let grants = Arc::new(GrantRegistry::new(session.epoch()).context("grant epoch")?);
        let parts = (
            Arc::clone(&session),
            grants,
            Arc::new(AtomicBool::new(false)),
        );
        let result = commit(effects, slot, &mut route, &parts, joined.witness, start);
        if result.is_err() {
            parts.2.store(true, Ordering::SeqCst);
            parts.1.close();
        }
        result
    });
    result.map_err(|error| {
        let closed = session.close_checked();
        let retired = route.as_mut().map_or(Ok(()), ActorRoute::retire);
        with_cleanup(error, both(closed, retired))
    })
}

fn heartbeat((actor, grants, stop): &SessionParts) -> Result<()> {
    actor.spawn_heartbeat(Arc::clone(grants), Arc::clone(stop))
}

fn publication_after_heartbeat(
    parts: &SessionParts,
    recovery: &Recovery,
    opening_stop: &AtomicBool,
) -> Result<impl Send + use<>> {
    let publication = recovery.publication(&*parts.0)?;
    ensure!(!opening_stop.load(Ordering::SeqCst), "opening stopped");
    Ok(publication)
}

/// The journal is the sole irreversible, fallible write. The slot and every other
/// reader stay locked through that write. On refusal no value (including P0) changed.
fn commit<G>(
    effects: &NativeInstalledEffects,
    slot: &ActorSlot,
    route: &mut Option<ActorRoute>,
    parts: &SessionParts,
    p3: P3,
    start: impl FnOnce(&SessionParts) -> Result<G>,
) -> Result<()> {
    let mut listener = effects
        .listener
        .lock()
        .map_err(|_| anyhow!("actor listener lock"))?;
    ensure!(
        listener.is_none() && route.is_some(),
        "actor listener already bound"
    );
    let mut session = effects
        .session
        .lock()
        .map_err(|_| anyhow!("actor session lock"))?;
    ensure!(session.is_none(), "actor route already bound");
    let mut qualifier = effects
        .qualifier
        .lock()
        .map_err(|_| anyhow!("qualifier lock"))?;
    ensure!(qualifier.is_none(), "qualifier already bound");
    let mut cached = effects
        .last_good
        .lock()
        .map_err(|_| anyhow!("admission cache lock"))?;
    slot.bind_after(
        parts.0.clone(),
        || {
            let publication = start(parts)?;
            ensure!(!parts.0.lost(), "actor lost before publication");
            effects.live.bind_route_journal(p3.journal)?;
            Ok(publication)
        },
        || {
            *session = Some(parts.clone());
            *qualifier = Some(p3.qualifier);
            *cached = p3.admission;
            *listener = route.take();
        },
    )
}

/// Stage pins are inputs only. Only a registered, manager-revalidated pair
/// with a live loss watch may implement the route authority.
fn registered_pair(
    pins: LaunchPins,
    prepare: impl FnOnce() -> Result<(ActorRoute, Placement)>,
) -> Result<(ActorRoute, Box<dyn PairAuthority>)> {
    ensure!(pins.coherent(), "stage launch tuple is incoherent");
    require_actor_launch()?;
    let (mut route, placement) = prepare()?;
    let result = launch::register_launch(route.listener_custody(), placement).and_then(|pair| {
        LivePair::open(pair, Instant::now() + super::super::authority::IO_DEADLINE)
    });
    match result {
        Ok(pair) => {
            // The shipping trace's `registered` success edge: the authenticated birth child.
            trace_marker::arxcovo_trace_registered(&pair.facts().child.pid);
            Ok((route, Box::new(pair)))
        }
        Err(error) => Err(with_cleanup(error, route.retire())),
    }
}

fn bind_actor_route(
    base: &Path,
    state: &Path,
    clock: &Arc<PairedClock>,
    config: impl FnOnce() -> Result<(RouteConfig, LaunchPins)>,
) -> Result<(ActorRoute, [u8; 16], Box<dyn PairAuthority>)> {
    require_actor_launch()?;
    let (config, pins) = config()?;
    let boot = config.boot;
    let (route, pair) = registered_pair(pins, || {
        let (installation, owner) = (config.installation, config.owner);
        let mut route = ActorRoute::bind(base, state, config, Arc::clone(clock))?;
        let placement = Placement::installed(pins, installation, owner)
            .map_err(|error| with_cleanup(error, route.retire()))?;
        Ok((route, placement))
    })?;
    Ok((route, boot, pair))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::unix::bootstrap::LaunchClosed;
    use std::{
        fs,
        os::unix::{fs::MetadataExt, net::UnixListener},
    };

    use crate::service::linux_test_installed::{
        InstalledTestRuntime, IntakeBinding, runtime::ReplyLifecycle,
    };

    #[test]
    fn cold_open_and_restart_preserve_p0_until_the_service_sampler_matures() {
        use std::cell::Cell;

        let [mature, stale, active, missing] = crate::service::guest_bus::pre_boot_readings();
        for invocation in 1..=2 {
            // A restart gets a cold sampler and its own one-use connection.
            let sample = Cell::new(None);
            let connection = Cell::new(Some(invocation));
            let open = || {
                let observed = Cell::new(false);
                activate_storage(
                    || Ok(&sample),
                    |watch| {
                        observed.set(true);
                        watch.get()
                    },
                    || {
                        assert!(observed.get());
                        Ok(connection.take().expect("P0 consumed twice"))
                    },
                    || panic!("premature launch slot closure"),
                )
            };
            for reading in [missing, Some(false), stale, active] {
                sample.set(reading);
                assert!(open().is_err());
                assert_eq!(connection.get(), Some(invocation));
            }
            sample.set(mature);
            let (watch, storage) = open().unwrap();
            assert_eq!(storage, invocation);
            assert_eq!(connection.get(), None);
            sample.set(active);
            assert_eq!(watch.get(), Some(false), "live admission must resample");
        }
    }

    #[test]
    fn sampler_failure_is_retryable_but_failed_p0_closes_the_slot() {
        use crate::vm::linux_storage::native::installed::Closed;
        let closed = std::cell::Cell::new(false);
        let open = |watch| {
            activate_storage(
                || watch,
                |&reading| reading,
                || Err::<(), _>(Closed::AllocatorUnavailable),
                || {
                    closed.set(true);
                    true
                },
            )
        };
        assert!(open(Err(std::io::Error::other("sampler unavailable"))).is_err());
        assert!(!closed.get());
        assert!(open(Ok(Some(true))).is_err());
        assert!(closed.get());
    }

    impl InstalledTestRuntime {
        pub(crate) fn assert_guest_release_withdrawal(
            self: &Arc<Self>,
            binding: &IntakeBinding,
            digest: [u8; 32],
            reply: &ReplyLifecycle,
            withdraw: impl FnOnce(),
        ) {
            let registry = &self.release.grants;
            let now = self.effects.now().0.monotonic_ms;
            let boot = [37; 16];
            let grants = {
                let held = self
                    .hold_live_release_for(binding, digest, reply, None)
                    .unwrap();
                [GrantKind::Start, GrantKind::Stop].map(|kind| {
                    let grant = grants::armed(&held, registry, now, || {
                        grants::issue_armed(boot, kind, now + 5_000).unwrap()
                    });
                    assert!(registry.admits(&grant, now));
                    (kind as u8, grant.wire())
                })
            };
            ActorSession::with_test_lanes(|actor| {
                let session = Arc::new(std::sync::Mutex::new(Some((
                    actor,
                    registry.clone(),
                    Arc::new(AtomicBool::new(false)),
                ))));
                let release = GuestRelease(Arc::downgrade(&session));
                let calls = std::cell::Cell::new(0);
                let authorize = |kind, wire: &[u8]| {
                    release.authorize_guest(
                        Instant::now() + std::time::Duration::from_secs(1),
                        Some((boot, kind, wire)),
                        &mut || calls.set(calls.get() + 1),
                    )
                };
                for (kind, wire) in &grants {
                    assert!(authorize(*kind, wire));
                    assert!(!authorize(5 - *kind, wire));
                }
                assert_eq!(calls.get(), 2);
                withdraw();
                assert_eq!(self.effects.now().0.monotonic_ms, now);
                for (kind, wire) in &grants {
                    assert!(!authorize(*kind, wire));
                }
                assert_eq!(calls.get(), 2);
            });
        }
    }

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
        let Err(error) = registered_pair(launch, || panic!("no launch slot")) else {
            panic!("a stage tuple must never compose a registered pair");
        };
        assert_eq!(error.downcast_ref::<LaunchClosed>(), Some(&LaunchClosed));
        let mut wrong = launch;
        wrong.launch_closure[0] ^= 1;
        assert!(registered_pair(wrong, || panic!("incoherent pins")).is_err());
    }
}

#[cfg(test)]
mod publication;
