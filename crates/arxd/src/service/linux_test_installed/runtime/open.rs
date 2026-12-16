//! The store and route bind under the construction lock before runtime registration.
#![forbid(unsafe_code)]

use super::{
    Arc, AtomicBool, DynLiveBackend, InstalledClock, InstalledLinuxSelection, InstalledTestEffects,
    InstalledTestRuntime, Mutex, Path, PathBuf, ReleaseGate, Result, SessionController, Shutdown,
    VmController, drain, enrollment_input, ensure_private_dir, hmac, recovery,
};
use crate::{store::vm::open_custody_sqlite, vm::VmPolicy};

impl InstalledTestRuntime {
    /// Open the installed Linux TEST runtime under `<state_root>/linux-test/`. Reconciles any
    /// durable Start boot intent against the held live journal BEFORE generic VM recovery.
    /// Starts no runtime jobs until `start_background` runs after ownership is registered.
    #[cfg(test)]
    pub(crate) fn open(
        state_root: &Path,
        selection: Arc<InstalledLinuxSelection>,
        effects: Arc<dyn InstalledTestEffects>,
        runtime_handle: tokio::runtime::Handle,
    ) -> Result<Arc<Self>> {
        Self::open_cancellable(
            state_root,
            selection,
            effects,
            runtime_handle,
            &Arc::new(AtomicBool::new(false)),
        )
    }

    pub(crate) fn open_cancellable(
        state_root: &Path,
        selection: Arc<InstalledLinuxSelection>,
        effects: Arc<dyn InstalledTestEffects>,
        runtime_handle: tokio::runtime::Handle,
        stop: &Arc<AtomicBool>,
    ) -> Result<Arc<Self>> {
        anyhow::ensure!(
            !stop.load(std::sync::atomic::Ordering::SeqCst),
            "TEST open cancelled"
        );
        // A failed or latched paired clock refuses before any TEST directory or store exists.
        if let Some(clock) = effects.paired_clock() {
            clock.sample()?;
        }
        let root: PathBuf = state_root.join("linux-test");
        let vm_dir = root.join("vm");
        ensure_private_dir(&root)?;
        ensure_private_dir(&vm_dir)?;

        let mut release = ReleaseGate::open(&root)?;
        // A journal created by this open cannot prove that an earlier submission is absent.
        let live_existed = root.join("live.sqlite3").try_exists()?;
        let (live_db, live_custody) = open_custody_sqlite(&root, "live")?;
        let sessions = SessionController::open(
            DynLiveBackend(effects.live_backend()),
            runtime_handle.clone(),
            live_db,
        )?;
        let witnesses = effects.witnesses();
        let binding = effects.enrollment_binding();
        let input = enrollment_input(&witnesses, binding);
        let startup = recovery::StartupReconciler::new(&sessions, live_existed, &input);
        let controller = Arc::new(VmController::open_with_pre_recovery(
            &vm_dir,
            VmPolicy::default(),
            InstalledClock(effects.clone()),
            |db, now| startup.reconcile(db, now),
        )?);
        let pre_unresolved = startup.unresolved();
        let resume = Mutex::new(startup.take_resume());
        let host_id = controller.foreground_host_id()?;
        let scope = controller.installed_ensure_enrollment(&input)?;

        #[cfg(test)]
        effects.on_store_open(&controller, &scope);
        effects.bind_store(&controller, &scope)?;
        anyhow::ensure!(
            !stop.load(std::sync::atomic::Ordering::SeqCst),
            "TEST open cancelled"
        );
        effects.bind_route(&controller, &scope, stop)?;
        let actor_registry = effects.grant_registry();
        let bind_actor = actor_registry.is_some();
        if let Some(grants) = actor_registry {
            release.grants = grants;
        }
        let release = Arc::new(release);
        if let Some(clock) = effects.paired_clock() {
            let fence = VmController::installed_fence_hook(&controller);
            let grants = Arc::downgrade(&release.grants);
            let release = Arc::downgrade(&release);
            let selection = Arc::downgrade(&selection);
            clock.on_failure(Box::new(move |last_good| {
                fence();
                // Drain the registry leaf before trying release state and the selection
                // writer, either of which this sample may already hold.
                if let Some(grants) = grants.upgrade() {
                    grants.close();
                }
                if let Some(release) = release.upgrade() {
                    release.close_after_clock_failure(
                        selection.upgrade().as_deref(),
                        last_good.release().utc_ms,
                    );
                }
            }));
            clock.sample()?;
        }

        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).map_err(|_| anyhow::anyhow!("cursor key unavailable"))?;
        let preimage_enrollment = selection.snapshot().enrollment;
        let instance = Arc::new(Self {
            selection,
            scope,
            controller,
            sessions,
            release,
            effects,
            host_id,
            cursor_key: hmac::Key::new(hmac::HMAC_SHA256, &secret),
            root,
            vm_dir,
            live_custody,
            shutdown: Shutdown::default(),
            stopped: AtomicBool::new(false),
            background_started: AtomicBool::new(false),
            jobs: drain::Jobs::new(runtime_handle),
            inverse_lock: tokio::sync::Mutex::new(()),
            qualify_serial: Arc::default(),
            preimage_enrollment,
            resume,
            startup_reaps: Mutex::default(),
        });
        instance.finish_open(bind_actor, pre_unresolved)?;
        Ok(instance)
    }

    fn finish_open(self: &Arc<Self>, bind_actor: bool, pre_unresolved: bool) -> Result<()> {
        if bind_actor {
            self.release
                .grants
                .runtime
                .set(Arc::downgrade(self))
                .map_err(|_| anyhow::anyhow!("guest runtime already bound"))?;
        }
        let (unresolved, reap) = self.reconcile_startup()?;
        *self
            .startup_reaps
            .lock()
            .map_err(|_| anyhow::anyhow!("startup recovery queue unavailable"))? = reap;
        if unresolved || pre_unresolved {
            // Spawn-free: a latched inverse is scheduled by `start_background` after registration.
            self.latch_unresolved();
        }
        Ok(())
    }
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
impl InstalledTestRuntime {
    /// The guest service already authenticated its peer at P2. Rebind the installed
    /// identity to the current strict selection, then hold both release locks for
    /// the synchronous nested effect. Start/Stop must also name the original grant.
    pub(in crate::service::linux_test_installed) fn authorize_guest(
        self: &Arc<Self>,
        until: std::time::Instant,
        grant: Option<([u8; 16], u8, &[u8])>,
        apply: &mut dyn FnMut(),
    ) -> bool {
        use std::sync::atomic::Ordering;
        let sc = &self.scope;
        let Ok(binding) = self
            .selection
            .read()
            .authenticate(Some((sc.uid, sc.gid)), &sc.principal)
        else {
            return false;
        };
        if self.stopped.load(Ordering::SeqCst) || std::time::Instant::now() >= until {
            return false;
        }
        let Ok(Ok(held)) = self.with_witness_connection(None, |db| {
            self.release
                .check_and_hold_live(&self.selection, &binding, None, |snap| {
                    self.sample_live(snap, db)
                })
        }) else {
            return false;
        };
        let Some(now) = super::mono_ms(&*self.effects) else {
            return false;
        };
        let remaining = until.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero()
            || self.stopped.load(Ordering::SeqCst)
            || !self.enrollment_in_scope(held.enrollment())
            || self.release.grants.closing()
            || remaining
                >= std::time::Duration::from_millis(
                    held.receipts_expire_mono_ms(u64::MAX).saturating_sub(now),
                )
            || grant.is_some_and(|(boot, kind, wire)| {
                !self.release.grants.guest_admitted(
                    boot,
                    kind,
                    wire,
                    held.proof.activation_digest,
                    now,
                )
            })
        {
            return false;
        }
        crate::store::vm::VmStore::without_waiting(apply);
        drop(held);
        true
    }
}
