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
        if let Some(grants) = effects.grant_registry() {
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
        let (unresolved, reap) = instance.reconcile_startup()?;
        *instance
            .startup_reaps
            .lock()
            .map_err(|_| anyhow::anyhow!("startup recovery queue unavailable"))? = reap;
        if unresolved || pre_unresolved {
            // Spawn-free: a latched inverse is scheduled by `start_background` after registration.
            instance.latch_unresolved();
        }
        Ok(instance)
    }
}
