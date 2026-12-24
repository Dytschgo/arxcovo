use super::*;
use crate::{
    mcp::vm::linux_test_run::{
        BootIdentity, DeliveryGuard, GracefulStop, Guarded, LiveBoot, OfflineTestVm,
        ReadinessChallenge, ReadinessWitness, ReleaseEvidence, StorageRelease,
    },
    service::{
        linux_test_installed::{
            GrantRegistry, InstalledTestEffects, Preparation, PublicPreimage,
            qualification_provenance,
            release::{
                LH02_SECCOMP_DIGEST, LiveWitnesses, QualificationRun, ReceiptKey, ReceiptRecord,
            },
            runtime::{BoxFuture, CloneEffectFailure, LiveBackendPort, QualificationResult},
        },
        linux_test_vm_enrollment::tests::{GID, PRINCIPAL, UID, active_for_peer},
        owner_cli::linux_test::{
            ACK, Bindings, ClockReading as ReleaseClockReading, NonzeroHex, Outcome, Purpose,
            ReleaseRecord,
        },
    },
    store::vm::{
        installed_linux::{
            InstalledScope, PreparationMember, PreparedCloneCustody, StorageScopeCustody,
            StorageWriterCustody,
        },
        linux_committed::proof::CommittedClone,
    },
    vm::{
        ArtifactEvidence, DiskClaim, FailureReason, HostObservation, Id, InstalledCreatePlan,
        Resources, VmController,
        paths::{ArtifactPin, FileIdentity},
    },
};
use arx_guest::protocol::{Response as GuestResponse, ScriptExecution, write_frame};
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::Read,
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        mpsc,
    },
};
use tokio::{sync::watch, time::Instant as TokioInstant};

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod composed;
mod custody_edges;
mod delivery;
mod delivery_edges;
mod drain_edges;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) mod joined;
mod r2_edges;
mod r3_edges;
mod receipt_edges;
mod recovery;
mod reopen_edges;
mod staging;
mod withdrawal_order;
mod writer_snapshot;

/// Exit status of a child process that reached its configured crash cut.
const CUT_EXIT: i32 = 42;

const START_UTC_MS: u64 = 1_800_000_000_000;
const START_MONO_MS: u64 = 10_000;
const TEMPLATE_ID: Id = [0x31; 16];
const GOLDEN_GEN: Id = [0x32; 16];
const RECIPE_ID: &str = "03030303030303030303030303030303";
const RECIPE_DIGEST: [u8; 32] = [0x33; 32];
type WriterWitness = Box<dyn Fn(&rusqlite::Connection) -> bool + Send + Sync>;
type ArmedBarrier = (mpsc::Sender<()>, mpsc::Receiver<()>);
/// Builds the live backend a composed test routes through, over each opened store.
type Route = Box<dyn Fn(Arc<crate::store::vm::VmStore>) -> Arc<dyn LiveBackendPort> + Send + Sync>;

fn hex16(byte: u8) -> NonzeroHex<16> {
    hex::encode([byte; 16]).parse().unwrap()
}

fn hex32(byte: u8) -> NonzeroHex<32> {
    hex::encode([byte; 32]).parse().unwrap()
}

#[derive(Default)]
struct LiveCounters {
    turnover_witness: std::sync::OnceLock<WriterWitness>,
    clones: AtomicU64,
    qualifies: AtomicU64,
    starts: AtomicU64,
    stops: AtomicU64,
    disposes: AtomicU64,
    restores: AtomicU64,
    require_writer_snapshot: AtomicBool,
    restart_re_attestations: AtomicU64,
    writable_media_version: AtomicU64,
    fail_release: AtomicBool,
    fail_clone: AtomicBool,
    fail_start_with_release: AtomicBool,
    wrong_dispose_vm: AtomicBool,
    expire_on_restart_checkpoint: AtomicBool,
    boots: Mutex<HashMap<Id, (BootIdentity, watch::Sender<()>)>>,
    boot_history: Mutex<Vec<BootIdentity>>,
    media_versions_on_boot: Mutex<Vec<u64>>,
    clone_files: Mutex<HashMap<Id, (PathBuf, PathBuf)>>,
    hold_clone_gate: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    after_clone_gate: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    transfer_gate: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    private_cleanups: AtomicU64,
    barriers: Mutex<HashMap<&'static str, ArmedBarrier>>,
    exit_at: Mutex<Option<&'static str>>,
    /// The opened store, so the fake guest settles a boot's Start permission as the real one.
    permits: Mutex<std::sync::Weak<crate::store::vm::VmStore>>,
    /// A composed test's real route: every backend call goes to it instead of the script.
    route: Mutex<Option<Route>>,
    routed: Mutex<Option<Arc<dyn LiveBackendPort>>>,
}

struct ControlledLiveBackend {
    counters: Arc<LiveCounters>,
}

impl ControlledLiveBackend {
    fn routed(&self) -> Option<Arc<dyn LiveBackendPort>> {
        self.counters.routed.lock().unwrap().clone()
    }
}

impl LiveBackendPort for ControlledLiveBackend {
    fn start(&self, boot: BootIdentity, by: TokioInstant) -> BoxFuture<'_, Option<LiveBoot>> {
        if let Some(route) = self.routed() {
            return Box::pin(async move { route.start(boot, by).await });
        }
        let counters = self.counters.clone();
        Box::pin(async move {
            let link = start_effect(&counters, boot)?;
            counters.settle_permit(boot, true);
            Some(link)
        })
    }

    fn start_guarded(
        &self,
        boot: BootIdentity,
        by: TokioInstant,
        fence: DeliveryGuard,
    ) -> BoxFuture<'_, Guarded<Option<LiveBoot>>> {
        if let Some(route) = self.routed() {
            return Box::pin(async move { route.start_guarded(boot, by, fence).await });
        }
        let counters = self.counters.clone();
        Box::pin(async move {
            counters.park_before_transfer().await;
            let mut link = None;
            let delivered = fence.deliver(boot, by, &mut || {
                counters.pass_barrier("start_transfer");
                link = Some(start_effect(&counters, boot));
                Ok(())
            });
            match (delivered, link) {
                (Ok(()), Some(link)) => {
                    // Lock order: VM store, then release gate. The transfer holds the gate, so
                    // waiting for the store inside it can deadlock against an admission.
                    if link.is_some() {
                        counters.settle_permit(boot, true);
                    }
                    Guarded::Delivered(link)
                }
                _ => Guarded::Refused,
            }
        })
    }

    fn readiness<'a>(
        &'a self,
        challenge: &'a ReadinessChallenge,
        by: TokioInstant,
    ) -> BoxFuture<'a, Option<ReadinessWitness>> {
        if let Some(route) = self.routed() {
            return Box::pin(async move { route.readiness(challenge, by).await });
        }
        Box::pin(async move {
            let arx_guest::protocol::Request::Hello {
                challenge: token, ..
            } = challenge.request()
            else {
                return None;
            };
            let mut buf = Vec::new();
            write_frame(
                &mut buf,
                &GuestResponse::HelloAck {
                    version: arx_guest::protocol::PROTOCOL_VERSION,
                    challenge: token,
                    script_execution: ScriptExecution::Available,
                },
            )
            .ok()?;
            challenge.verify(&buf)
        })
    }

    fn graceful_stop(&self, boot: BootIdentity, by: TokioInstant) -> BoxFuture<'_, GracefulStop> {
        if let Some(route) = self.routed() {
            return Box::pin(async move { route.graceful_stop(boot, by).await });
        }
        let counters = self.counters.clone();
        Box::pin(async move { stop_effect(&counters, boot) })
    }

    fn graceful_stop_guarded(
        &self,
        boot: BootIdentity,
        by: TokioInstant,
        fence: DeliveryGuard,
    ) -> BoxFuture<'_, Guarded<GracefulStop>> {
        if let Some(route) = self.routed() {
            return Box::pin(async move { route.graceful_stop_guarded(boot, by, fence).await });
        }
        let counters = self.counters.clone();
        Box::pin(async move {
            counters.park_before_transfer().await;
            let mut stop = None;
            let delivered = fence.deliver(boot, by, &mut || {
                stop = Some(stop_effect(&counters, boot));
                Ok(())
            });
            match (delivered, stop) {
                (Ok(()), Some(stop)) => Guarded::Delivered(stop),
                _ => Guarded::Refused,
            }
        })
    }

    fn force_reap(
        &self,
        boot: BootIdentity,
        by: TokioInstant,
    ) -> BoxFuture<'_, Option<ReleaseEvidence>> {
        if let Some(route) = self.routed() {
            return Box::pin(async move { route.force_reap(boot, by).await });
        }
        let counters = self.counters.clone();
        Box::pin(async move { private_release(&counters, boot) })
    }

    fn recover(
        &self,
        boot: BootIdentity,
        by: TokioInstant,
    ) -> BoxFuture<'_, Option<ReleaseEvidence>> {
        if let Some(route) = self.routed() {
            return Box::pin(async move { route.recover(boot, by).await });
        }
        let counters = self.counters.clone();
        Box::pin(async move { private_release(&counters, boot) })
    }

    fn dispose(
        &self,
        offline: OfflineTestVm,
        by: TokioInstant,
    ) -> BoxFuture<'_, Option<StorageRelease>> {
        if let Some(route) = self.routed() {
            return Box::pin(async move { route.dispose(offline, by).await });
        }
        let counters = self.counters.clone();
        Box::pin(async move {
            counters.disposes.fetch_add(1, Ordering::SeqCst);
            let mut target = offline.vm();
            if counters.wrong_dispose_vm.load(Ordering::SeqCst) {
                target.vm_id[0] ^= 0xff;
            }
            StorageRelease::verified(target, true, true)
        })
    }
}

/// Private force/reap and recovery, counted independently of public delivery.
fn private_release(counters: &LiveCounters, boot: BootIdentity) -> Option<ReleaseEvidence> {
    counters.private_cleanups.fetch_add(1, Ordering::SeqCst);
    if counters.fail_release.load(Ordering::SeqCst) {
        return None;
    }
    counters.boots.lock().unwrap().remove(&boot.vm.vm_id);
    counters.settle_permit(boot, false);
    ReleaseEvidence::verified(boot, true, true)
}

/// The actual public Start effect; runs only inside an authorized transfer.
fn start_effect(counters: &LiveCounters, boot: BootIdentity) -> Option<LiveBoot> {
    counters.starts.fetch_add(1, Ordering::SeqCst);
    if counters.fail_start_with_release.load(Ordering::SeqCst) {
        return None;
    }
    let media_ver = counters.writable_media_version.load(Ordering::SeqCst);
    counters
        .media_versions_on_boot
        .lock()
        .unwrap()
        .push(media_ver);
    counters.boot_history.lock().unwrap().push(boot);
    let (tx, rx) = watch::channel(());
    counters
        .boots
        .lock()
        .unwrap()
        .insert(boot.vm.vm_id, (boot, tx));
    Some(LiveBoot {
        identity: boot,
        guest_connected: rx,
    })
}

/// The actual public graceful Stop effect, writing changed guest bytes to the clone disk.
fn stop_effect(counters: &LiveCounters, boot: BootIdentity) -> GracefulStop {
    counters.stops.fetch_add(1, Ordering::SeqCst);
    if counters.fail_release.load(Ordering::SeqCst) {
        return GracefulStop::NeedsReap;
    }
    counters.boots.lock().unwrap().remove(&boot.vm.vm_id);
    let next_ver = counters
        .writable_media_version
        .fetch_add(1, Ordering::SeqCst)
        + 1;
    if let Some((disk_path, _)) = counters.clone_files.lock().unwrap().get(&boot.vm.vm_id) {
        let mut payload = [0xaau8; 64];
        payload[..8].copy_from_slice(&next_ver.to_le_bytes());
        let _ = std::fs::write(disk_path, payload);
    }
    GracefulStop::Released(ReleaseEvidence::verified(boot, true, true).unwrap())
}

impl LiveCounters {
    /// The fake guest's own permission step: a launched boot reserves, a released unused one
    /// cancels; anything already terminal is left as it is.
    fn settle_permit(&self, boot: BootIdentity, launched: bool) {
        let store = self.permits.lock().unwrap().upgrade();
        if let Some(store) = store {
            store
                .transact(|db| {
                    crate::store::vm::linux_test::start_permit::settle_for_fixture(
                        db,
                        boot.boot_id,
                        launched,
                    )
                })
                .unwrap();
        }
    }

    /// Exit at a configured crash cut, or park at an armed barrier until released.
    fn pass_barrier(&self, point: &'static str) {
        if *self.exit_at.lock().unwrap() == Some(point) {
            std::process::exit(CUT_EXIT);
        }
        let parked = self.barriers.lock().unwrap().remove(point);
        if let Some((entered, release)) = parked {
            let _ = (entered.send(()), release.recv());
        }
    }

    /// Park inside the backend just before its final transfer when a test armed the gate.
    async fn park_before_transfer(&self) {
        let gate = self.transfer_gate.lock().unwrap().take();
        if let Some((entered, release)) = gate {
            entered.notify_one();
            release.notified().await;
        }
    }
}

struct ControlledState {
    utc_ms: u64,
    mono_ms: u64,
    witnesses: LiveWitnesses,
    lh02_id: NonzeroHex<16>,
    lh03_id: NonzeroHex<16>,
    receipt_ttl_ms: u64,
    qualify_candidate:
        Option<Arc<crate::service::linux_test_vm_enrollment::ValidatedLinuxTestVmEnrollment>>,
    qualify_fail: bool,
    restore_fail: bool,
    enrollment_binding_salt: u8,
    /// Qualify through a staged one-use preparation with v2 provenance and an absent public
    /// preimage (`staging::tracked_preparation`).
    tracked: bool,
    qualification_stage: Option<[u8; 32]>,
    /// Applied to the staged preparation, which then disagrees with the live witnesses.
    preparation_edit: Option<fn(&mut Preparation)>,
}

#[derive(Clone)]
struct ControlledEffects {
    state: Arc<Mutex<ControlledState>>,
    counters: Arc<LiveCounters>,
    signer: Arc<Ed25519KeyPair>,
    media_root: Arc<PathBuf>,
    _media_tmp: Arc<tempfile::TempDir>,
    next_scope_gid: Arc<AtomicU32>,
    seed_template: bool,
    guest_grants: Option<Arc<GrantRegistry>>,
    paired_clock: Option<Arc<crate::service::linux_test_installed::clock::PairedClock>>,
}

impl ControlledEffects {
    fn new(invocation_byte: u8) -> Self {
        let mut seed = [0x42u8; 32];
        seed[0] = invocation_byte;
        let signer = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let media_tmp = private_temp();
        let pubkey: [u8; 32] = signer.public_key().as_ref().try_into().unwrap();
        let witnesses = LiveWitnesses {
            transaction_id: hex16(0x11),
            deployment_id: hex16(0x12),
            candidate_digest: hex32(0x13),
            policy_clearance_digest: hex32(0x14),
            running_elf_digest: hex32(0x15),
            source_revision: [0x16; 32],
            host_boot_id: hex16(0x17),
            service_invocation_id: hex16(invocation_byte),
            principal: PRINCIPAL.to_owned(),
            uid: UID,
            gid: GID,
            enrollment_generation: 1,
            golden_generation: GOLDEN_GEN,
            asset_generation: [0x18; 32],
            cgroup_identity: [0x19; 32],
            storage_mount_identity: [0x1a; 32],
            writer_identity: [0x1b; 32],
            endpoint_identity: [0x1c; 32],
            public_preimage_digest: drain_edges::opened_preimage(),
            recovery_public_key: pubkey,
            custody_intact: true,
        };
        Self {
            state: Arc::new(Mutex::new(ControlledState {
                utc_ms: START_UTC_MS,
                mono_ms: START_MONO_MS,
                witnesses,
                lh02_id: hex16(0x21),
                lh03_id: hex16(0x22),
                receipt_ttl_ms: 600_000,
                qualify_candidate: None,
                qualify_fail: false,
                restore_fail: false,
                enrollment_binding_salt: 1,
                tracked: false,
                qualification_stage: None,
                preparation_edit: None,
            })),
            counters: Arc::new(LiveCounters {
                writable_media_version: AtomicU64::new(1),
                ..LiveCounters::default()
            }),
            signer: Arc::new(signer),
            media_root: Arc::new(media_tmp.path().to_path_buf()),
            _media_tmp: Arc::new(media_tmp),
            next_scope_gid: Arc::new(AtomicU32::new(100)),
            seed_template: true,
            guest_grants: None,
            paired_clock: None,
        }
    }

    /// Park the next pass through runtime barrier `point` until the returned sender fires.
    fn park(&self, point: &'static str) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let ((entered_tx, entered), (release, release_rx)) = (mpsc::channel(), mpsc::channel());
        let mut barriers = self.counters.barriers.lock().unwrap();
        barriers.insert(point, (entered_tx, release_rx));
        (entered, release)
    }

    /// Share clone media under `root` so a reopened process sees the same verified paths.
    fn with_media_root(mut self, root: PathBuf) -> Self {
        self.media_root = Arc::new(root);
        self
    }

    fn adopt_clone_media(&self, vm_id: Id) {
        let dir = self.media_root.join(hex::encode(vm_id));
        let mut files = self.counters.clone_files.lock().unwrap();
        files.insert(vm_id, (dir.join("disk.img"), dir.join("vars.img")));
    }

    fn advance(&self, ms: i64) {
        let mut st = self.state.lock().unwrap();
        st.utc_ms = st.utc_ms.saturating_add_signed(ms);
        st.mono_ms = st.mono_ms.saturating_add_signed(ms);
    }

    fn advance_utc(&self, ms: i64) {
        let mut st = self.state.lock().unwrap();
        st.utc_ms = st.utc_ms.saturating_add_signed(ms);
    }

    fn advance_mono(&self, ms: i64) {
        let mut st = self.state.lock().unwrap();
        st.mono_ms = st.mono_ms.saturating_add_signed(ms);
    }

    fn request_key(&self, nonce: u64) -> String {
        let now = self.state.lock().unwrap().utc_ms;
        format!("{now:016x}{nonce:016x}")
    }

    fn bindings(&self, nonce_byte: u8, ttl_ms: u64) -> Bindings {
        let st = self.state.lock().unwrap();
        let w = &st.witnesses;
        Bindings {
            transaction_id: w.transaction_id,
            deployment_id: w.deployment_id,
            candidate_digest: w.candidate_digest,
            policy_clearance_digest: w.policy_clearance_digest,
            running_elf_digest: w.running_elf_digest,
            host_boot_id: w.host_boot_id,
            service_invocation_id: w.service_invocation_id,
            principal: w.principal.clone(),
            uid: w.uid,
            gid: w.gid,
            lh02_receipt_id: st.lh02_id,
            lh03_receipt_id: st.lh03_id,
            expires_utc_ms: st.utc_ms + ttl_ms,
            expires_monotonic_ms: st.mono_ms + ttl_ms,
            release_nonce: hex32(nonce_byte),
        }
    }

    /// Sign `record` and frame it with its exact payload bytes preserved.
    fn envelope(
        &self,
        verb: &str,
        purpose: Purpose,
        record: &ReleaseRecord,
    ) -> (Vec<u8>, [u8; 32]) {
        let payload = serde_json::to_vec(record).unwrap();
        let digest: [u8; 32] = sha2::Sha256::digest(&payload).into();
        let sig = self.signer.sign(&purpose.signing_bytes(&payload).unwrap());
        let exact = format!(
            r#"{{"verb":"{verb}","payload":{},"signature":"{}"}}"#,
            std::str::from_utf8(&payload).unwrap(),
            hex::encode(sig.as_ref())
        );
        (exact.into_bytes(), digest)
    }

    fn sign_activate(&self, nonce_byte: u8, ttl_ms: u64) -> (Vec<u8>, [u8; 32]) {
        let bindings = self.bindings(nonce_byte, ttl_ms);
        let record = ReleaseRecord::Activate {
            version: 1,
            bindings,
        };
        self.envelope("activate", Purpose::Activate, &record)
    }

    fn sign_revoke(&self, activation_digest: [u8; 32], nonce_byte: u8) -> Vec<u8> {
        let record = ReleaseRecord::Revoke {
            version: 1,
            bindings: self.bindings(nonce_byte, 600_000),
            activation_digest: hex::encode(activation_digest).parse().unwrap(),
        };
        self.envelope("revoke", Purpose::Revoke, &record).0
    }
}

impl InstalledTestEffects for ControlledEffects {
    fn grant_registry(&self) -> Option<Arc<GrantRegistry>> {
        self.guest_grants.clone()
    }

    fn paired_clock(&self) -> Option<&crate::service::linux_test_installed::clock::PairedClock> {
        self.paired_clock.as_deref()
    }

    fn now(&self) -> (ReleaseClockReading, std::time::Instant) {
        let st = self.state.lock().unwrap();
        (
            ReleaseClockReading {
                utc_ms: st.utc_ms,
                monotonic_ms: st.mono_ms,
            },
            std::time::Instant::now(),
        )
    }

    fn witnesses(&self) -> LiveWitnesses {
        self.state.lock().unwrap().witnesses.clone()
    }

    fn uses_writer_snapshot(&self) -> bool {
        self.counters.require_writer_snapshot.load(Ordering::SeqCst)
    }

    fn witnesses_in(&self, db: Option<&rusqlite::Connection>) -> LiveWitnesses {
        let mut witnesses = self.witnesses();
        if self.uses_writer_snapshot() {
            witnesses.custody_intact &= db.is_some_and(|db| {
                if let Some(witness) = self.counters.turnover_witness.get() {
                    return witness(db);
                }
                db.query_row(
                    "SELECT epoch FROM linux_test_writer_v1 WHERE singleton=1",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .is_ok_and(|epoch| epoch == 7)
            });
        }
        witnesses
    }

    fn enrollment_binding(&self) -> (Id, Id, [u8; 32], u64) {
        let salt = self.state.lock().unwrap().enrollment_binding_salt;
        let mut digest = [0x61; 32];
        digest[0] = salt;
        (TEMPLATE_ID, GOLDEN_GEN, digest, 1)
    }

    fn host_observation(&self) -> (HostObservation, Resources) {
        (
            HostObservation {
                owner_idle: Some(true),
                logical_cpus: Some(8),
                available_ram: Some(32 * 1024 * 1024 * 1024),
                capacity: Some(crate::vm::Capacity {
                    free_bytes: 128 * 1024 * 1024 * 1024,
                    managed_bytes: 0,
                }),
            },
            Resources {
                vcpus: 2,
                guest_ram: 1024 * 1024 * 1024,
                overhead_ram: 256 * 1024 * 1024,
            },
        )
    }

    fn clone_disk_claim(&self) -> DiskClaim {
        DiskClaim {
            images: 128,
            metadata: 0,
            staging: 0,
        }
    }

    fn live_backend(&self) -> Arc<dyn LiveBackendPort> {
        Arc::new(ControlledLiveBackend {
            counters: self.counters.clone(),
        })
    }

    fn storage_writer_custody(&self) -> anyhow::Result<StorageWriterCustody> {
        let st = self.state.lock().unwrap();
        let mut journal = [0x51u8; 32];
        journal[0] = st.enrollment_binding_salt.max(1);
        let mut binding = [0x52u8; 32];
        binding[0] = st.enrollment_binding_salt.max(1);
        let mut boot_id = [0x53u8; 16];
        boot_id[0] = st.enrollment_binding_salt.max(1);
        Ok(StorageWriterCustody {
            journal,
            boot_id,
            binding,
        })
    }

    fn allocate_storage_scope(&self, vm_id: Id) -> anyhow::Result<StorageScopeCustody> {
        let gid = self.next_scope_gid.fetch_add(1, Ordering::SeqCst);
        let mut scope_id = vm_id;
        scope_id[15] ^= 0x5a;
        if scope_id == [0; 16] {
            scope_id[0] = 1;
        }
        Ok(StorageScopeCustody {
            id: scope_id,
            gid,
            anchor: vm_id,
            baseline_objects: 1,
            baseline_bytes: 0,
        })
    }

    fn prepare_clone(
        &self,
        plan: &InstalledCreatePlan,
        authorize: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> BoxFuture<'_, std::result::Result<PreparedCloneCustody, CloneEffectFailure>> {
        let counters = self.counters.clone();
        let disk_key = plan.slots.disk.key;
        let vars_key = plan.slots.vars.key;
        let vm_id = plan.owned_vm.vm_id;
        let op_id = plan.operation.id;
        let media_dir = self.media_root.join(hex::encode(vm_id));
        Box::pin(async move {
            let gate = counters.hold_clone_gate.lock().unwrap().take();
            if let Some((entered, release)) = gate {
                entered.notify_one();
                release.notified().await;
            }
            if !authorize() || counters.fail_clone.load(Ordering::SeqCst) {
                return Err(CloneEffectFailure {
                    cleanup_confirmed: true,
                    cause: Some(FailureReason::CloneFailed),
                });
            }
            let _ = std::fs::create_dir_all(&media_dir);
            let disk_path = media_dir.join("disk.img");
            let vars_path = media_dir.join("vars.img");
            let disk_bytes = [0xaau8; 64];
            let vars_bytes = [0xbbu8; 64];
            let _ = std::fs::write(&disk_path, disk_bytes);
            let _ = std::fs::write(&vars_path, vars_bytes);
            let disk_sha: [u8; 32] = Sha256::digest(disk_bytes).into();
            let vars_sha: [u8; 32] = Sha256::digest(vars_bytes).into();
            counters.clones.fetch_add(1, Ordering::SeqCst);
            counters
                .clone_files
                .lock()
                .unwrap()
                .insert(vm_id, (disk_path, vars_path));
            let slot_dir = [9u8; 16];
            let member = |file: Id, tag: u8| PreparationMember {
                volume: 7,
                file,
                created_secs: 1_700_000_000,
                created_nanos: u32::from(tag),
                incarnation: [tag.max(1); 16],
            };
            let evidence = [
                ArtifactEvidence {
                    identity: FileIdentity {
                        volume: 7,
                        file: disk_key,
                    },
                    directory: slot_dir,
                    pin: ArtifactPin {
                        size: 64,
                        sha256: disk_sha,
                    },
                },
                ArtifactEvidence {
                    identity: FileIdentity {
                        volume: 7,
                        file: vars_key,
                    },
                    directory: slot_dir,
                    pin: ArtifactPin {
                        size: 64,
                        sha256: vars_sha,
                    },
                },
            ];
            let seed = ArtifactPin {
                size: 32,
                sha256: [0xcc; 32],
            };
            let after_gate = counters.after_clone_gate.lock().unwrap().take();
            if let Some((entered, release)) = after_gate {
                entered.notify_one();
                release.notified().await;
            }
            Ok(PreparedCloneCustody {
                evidence,
                seed,
                root: member([8u8; 16], 1),
                slot: member(slot_dir, 2),
                seed_member: member(op_id, 3),
                disk_member: member(disk_key, 4),
                vars_member: member(vars_key, 5),
            })
        })
    }

    fn qualify(
        &self,
        witnesses: &LiveWitnesses,
        now: ReleaseClockReading,
    ) -> BoxFuture<'_, anyhow::Result<QualificationResult>> {
        self.counters.qualifies.fetch_add(1, Ordering::SeqCst);
        let st = self.state.lock().unwrap();
        let fail = st.qualify_fail;
        let candidate = st.qualify_candidate.clone();
        let lh02_id = st.lh02_id;
        let lh03_id = st.lh03_id;
        let ttl = st.receipt_ttl_ms;
        let prep = st
            .tracked
            .then(|| staging::tracked_preparation(&st.witnesses));
        let w = witnesses.clone();
        Box::pin(async move {
            anyhow::ensure!(!fail, "injected qualification refusal");
            let make = |key, id, seccomp| ReceiptRecord {
                key,
                receipt_id: id,
                service_invocation_id: w.service_invocation_id,
                host_boot_id: w.host_boot_id,
                running_elf_digest: w.running_elf_digest,
                source_revision: w.source_revision,
                enrollment_generation: w.enrollment_generation,
                golden_generation: w.golden_generation,
                asset_generation: w.asset_generation,
                cgroup_identity: w.cgroup_identity,
                storage_mount_identity: w.storage_mount_identity,
                writer_identity: w.writer_identity,
                endpoint_identity: w.endpoint_identity,
                seccomp_digest: seccomp,
                observed_utc_ms: now.utc_ms,
                expires_utc_ms: now.utc_ms + ttl,
                observed_monotonic_ms: now.monotonic_ms,
                expires_monotonic_ms: now.monotonic_ms + ttl,
            };
            let (lh02, lh03) = (
                make(ReceiptKey::Lh02, lh02_id, Some(LH02_SECCOMP_DIGEST)),
                make(ReceiptKey::Lh03, lh03_id, None),
            );
            let provenance = prep
                .map(|p| qualification_provenance(p, &lh02, &lh03, &w))
                .transpose()?;
            Ok(QualificationResult {
                candidate,
                lh02,
                lh03,
                provenance,
            })
        })
    }

    fn preparation(&self) -> anyhow::Result<Option<Preparation>> {
        let st = self.state.lock().unwrap();
        Ok(st.tracked.then(|| {
            let mut preparation = staging::tracked_preparation(&st.witnesses);
            if let Some(edit) = st.preparation_edit {
                edit(&mut preparation);
            }
            preparation
        }))
    }

    fn qualification_stage(&self) -> Option<[u8; 32]> {
        self.state.lock().unwrap().qualification_stage
    }

    fn qualify_with_run(
        &self,
        witnesses: &LiveWitnesses,
        now: ReleaseClockReading,
        run: Option<QualificationRun>,
    ) -> BoxFuture<'_, anyhow::Result<QualificationResult>> {
        let witnesses = witnesses.clone();
        Box::pin(async move {
            match (self.preparation()?, run) {
                (Some(preparation), Some(run)) => {
                    let stage = self
                        .qualification_stage()
                        .ok_or_else(|| anyhow::anyhow!("qualification stage unavailable"))?;
                    run.check(preparation, stage, now)?;
                }
                (None, None) => {}
                _ => anyhow::bail!("qualification preparation and run must agree"),
            }
            self.qualify(&witnesses, now).await
        })
    }

    fn public_preimage(&self) -> anyhow::Result<Option<PublicPreimage>> {
        let tracked = self.state.lock().unwrap().tracked;
        Ok(tracked.then(staging::absent_public))
    }

    fn restore_preimage(&self) -> anyhow::Result<()> {
        anyhow::ensure!(!self.state.lock().unwrap().restore_fail, "restore failed");
        self.counters.restores.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// Reopen the clone's writable disk and VARS through the verified clone paths recorded at
    /// preparation, check contents, and hand both handles to `RestartMediaProof::hold`.
    fn open_restart_media(
        &self,
        committed: &CommittedClone,
    ) -> anyhow::Result<(std::fs::File, std::fs::File)> {
        let (disk_path, vars_path) = self
            .counters
            .clone_files
            .lock()
            .unwrap()
            .get(&committed.vm)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("clone media paths missing on disk"))?;
        let mut disk_file = std::fs::File::open(&disk_path)?;
        let mut vars_file = std::fs::File::open(&vars_path)?;
        let (mut disk_buf, mut vars_buf) = (Vec::new(), Vec::new());
        disk_file.read_to_end(&mut disk_buf)?;
        vars_file.read_to_end(&mut vars_buf)?;
        let vars_sha: [u8; 32] = Sha256::digest(&vars_buf).into();
        anyhow::ensure!(
            vars_sha == committed.pair[1].pin.sha256,
            "vars media digest changed unexpectedly"
        );
        let disk_sha: [u8; 32] = Sha256::digest(&disk_buf).into();
        anyhow::ensure!(
            disk_sha != committed.pair[0].pin.sha256,
            "restart re-attestation requires changed writable disk bytes on reopened descriptor"
        );
        if self
            .counters
            .expire_on_restart_checkpoint
            .swap(false, Ordering::SeqCst)
        {
            self.advance(600_000);
        }
        self.counters
            .restart_re_attestations
            .fetch_add(1, Ordering::SeqCst);
        Ok((disk_file, vars_file))
    }

    fn matches_candidate_paths(&self, test_root: &str, golden_path: &str) -> bool {
        let expected = active_for_peer(UID, GID);
        expected.paths() == (test_root, golden_path)
    }

    fn expiry_poll_interval(&self) -> Duration {
        Duration::from_millis(25)
    }

    fn on_store_open(
        &self,
        controller: &VmController<crate::service::linux_test_installed::runtime::InstalledClock>,
        _scope: &InstalledScope,
    ) {
        let store = controller.share_native_store();
        *self.counters.permits.lock().unwrap() = Arc::downgrade(&store);
        if let Some(route) = &*self.counters.route.lock().unwrap() {
            *self.counters.routed.lock().unwrap() = Some(route(store));
        }
        if self.seed_template {
            controller
                .installed_seed_template(TEMPLATE_ID, GOLDEN_GEN, RECIPE_ID, RECIPE_DIGEST)
                .unwrap();
        }
    }

    fn barrier(&self, point: &'static str) {
        self.counters.pass_barrier(point);
    }
}

async fn send_arxq(endpoint: &Endpoint, token: char, payload: &[u8]) -> Option<Outcome> {
    let mut stream = local::fixture_connect(endpoint.clone()).await;
    stream
        .write_all(format!("ARXQ {}\n", token.to_string().repeat(64)).as_bytes())
        .await
        .ok()?;
    let mut ack = [0u8; 3];
    stream.read_exact(&mut ack).await.ok()?;
    if &ack != ACK {
        return None;
    }
    let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
    stream.write_all(&len).await.ok()?;
    stream.write_all(payload).await.ok()?;
    #[cfg(unix)]
    stream.shutdown().await.ok()?;
    #[cfg(windows)]
    stream.flush().await.ok()?;
    let mut rlen = [0u8; 4];
    stream.read_exact(&mut rlen).await.ok()?;
    let mut body = vec![0u8; u32::from_be_bytes(rlen) as usize];
    stream.read_exact(&mut body).await.ok()?;
    let reply: Value = serde_json::from_slice(&body).ok()?;
    serde_json::from_value(reply["outcome"].clone()).ok()
}

async fn arxq_qualify(endpoint: &Endpoint) -> Outcome {
    send_arxq(endpoint, 'a', br#"{"verb":"qualify"}"#)
        .await
        .expect("qualify reply")
}

async fn vm_tool<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut BufReader<S>,
    name: &str,
    arguments: Value,
) -> Value {
    let reply = exchange(raw, call(name, &arguments)).await;
    let row = &reply["result"]["structuredContent"];
    assert!(row["ok"].is_boolean(), "{reply}");
    assert_eq!(reply["result"]["isError"], row["ok"] == false);
    row.clone()
}

async fn wait_terminal<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut BufReader<S>,
    op_id: &str,
) -> Value {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let status = vm_tool(raw, "vm_operation", json!({"operation_id": op_id})).await;
            assert_eq!(status["ok"], true, "{status}");
            if status["state"] != "pending" {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("operation terminal timeout")
}

async fn tool_names<S: AsyncRead + AsyncWrite + Unpin>(raw: &mut BufReader<S>) -> Vec<String> {
    let listed = exchange(raw, json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).await;
    listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect()
}

fn service_agent_activity_count(dir: &Path) -> i64 {
    let db = rusqlite::Connection::open(dir.join("activity.sqlite3")).unwrap();
    db.query_row(
        "SELECT count(*) FROM activity WHERE principal != 'abandoned' AND actor_kind='agent'",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

// request_ids carry START_UTC_MS (0x000001a3185c5000), so every parser argument stays valid.
const SEVEN_VM_CALLS: [(&str, &str); 7] = [
    ("vm_catalog", "{}"),
    ("vm_list", "{}"),
    ("vm_get", r#"{"vm_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#),
    (
        "vm_operation",
        r#"{"operation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
    ),
    (
        "vm_create",
        r#"{"template_id":"31313131313131313131313131313131","request_id":"000001a3185c50000101010101010101"}"#,
    ),
    (
        "vm_start",
        r#"{"vm_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","request_id":"000001a3185c50000101010101010101"}"#,
    ),
    (
        "vm_stop",
        r#"{"vm_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","request_id":"000001a3185c50000101010101010101"}"#,
    ),
];

fn vm_and_live_counts(dir: &Path) -> (i64, i64, i64) {
    let vm_path = dir.join("linux-test/vm/activity.sqlite3");
    let vm_rows = if vm_path.exists() {
        let db = rusqlite::Connection::open(vm_path).unwrap();
        db.query_row("SELECT count(*) FROM activity", [], |r| r.get(0))
            .unwrap()
    } else {
        0
    };
    let live_path = dir.join("linux-test/live.sqlite3");
    let (live_vms, live_ops) = if live_path.exists() {
        let db = rusqlite::Connection::open(live_path).unwrap();
        let vms = db
            .query_row("SELECT count(*) FROM test_live_vms", [], |r| r.get(0))
            .unwrap();
        let ops = db
            .query_row("SELECT count(*) FROM test_live_operations", [], |r| {
                r.get(0)
            })
            .unwrap();
        (vms, ops)
    } else {
        (0, 0)
    };
    (vm_rows, live_vms, live_ops)
}

/// Poll `done` every 20 ms for at most 5 s, panicking with `what` on timeout. Effect counters
/// move inside the effect, before the runtime commits the durable transition that follows it,
/// so a test must wait here on the committed row rather than on the counter alone.
async fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let settled = tokio::time::timeout(Duration::from_secs(5), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(settled.is_ok(), "{what}");
}

fn read_only_db(path: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
}

/// Whether the expiry reaper durably committed `vm_id`'s tombstone in `vm/activity.sqlite3`.
fn vm_tombstone_committed(dir: &Path, vm_id: &str) -> bool {
    let vm: Id = hex::decode(vm_id).unwrap().try_into().unwrap();
    let db = read_only_db(&dir.join("linux-test/vm/activity.sqlite3"));
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM vm_tombstones WHERE id=?1 AND principal=?2)",
        rusqlite::params![vm, PRINCIPAL],
        |r| r.get(0),
    )
    .unwrap()
}

/// Whether the internal inverse durably completed in `release.sqlite3`: no pending obligation
/// remains and the inverted activation is `revoked`.
fn release_inverse_committed(dir: &Path) -> bool {
    let db = read_only_db(&dir.join("linux-test/release.sqlite3"));
    let (pending, revoked): (i64, i64) = db
        .query_row(
            "SELECT (SELECT count(*) FROM release_pending_inverse),
                    (SELECT count(*) FROM release_activations WHERE status='revoked')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    pending == 0 && revoked >= 1
}

async fn assert_all_seven_closed_zero_audit(
    raw: &mut BufReader<impl AsyncRead + AsyncWrite + Unpin>,
    dir: &Path,
) {
    let before = service_agent_activity_count(dir);
    let before_vm_live = vm_and_live_counts(dir);
    assert_eq!(
        tool_names(raw).await,
        [
            "list_hosts",
            "list_activity",
            "run_command",
            "discover_tools"
        ]
    );
    for (name, args_str) in SEVEN_VM_CALLS {
        let args: Value = serde_json::from_str(args_str).unwrap();
        let resp = exchange(raw, call(name, &args)).await;
        assert_eq!(
            resp["error"],
            json!({"code": -32602, "message": "unknown tool or arguments"}),
            "closed tool {name} must return exact -32602 without data or echoed name"
        );
    }
    assert_eq!(
        service_agent_activity_count(dir),
        before,
        "closed calls to the 7 VM tools must produce ZERO public activity rows"
    );
    assert_eq!(
        vm_and_live_counts(dir),
        before_vm_live,
        "closed calls to the 7 VM tools must leave VM refusal ledger and F-1 live journal untouched"
    );
}

const EXPECTED_ELEVEN: [&str; 11] = [
    "list_hosts",
    "list_activity",
    "run_command",
    "discover_tools",
    "vm_catalog",
    "vm_list",
    "vm_get",
    "vm_operation",
    "vm_create",
    "vm_start",
    "vm_stop",
];

async fn assert_composition_cell(linux_owner: bool, selected_initial: bool) {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x41));
    if !selected_initial {
        effects.stage_candidate();
    }
    let mut hooks = injected(dir.path(), None);
    hooks.linux_owner = linux_owner;
    hooks.linux_test_peer = Some((UID, GID));
    if selected_initial {
        hooks.linux_test_enrollment = Some((UID, GID));
        hooks.linux_test_effects = Some(effects.clone());
    } else {
        // Without an enabled selection, the staged control peer opens TEST lazily.
        hooks.linux_test_staged_peer = Some((UID, GID, PRINCIPAL));
        hooks.linux_test_lazy_effects = Some(effects.clone());
    }
    let endpoint = hooks.endpoint.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let ready = Arc::new(Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let dir_path = dir.path().to_path_buf();
    let fx = effects.clone();
    let client = async {
        ready.notified().await;
        let mut conn = connect(&endpoint).await;
        assert_all_seven_closed_zero_audit(&mut conn, &dir_path).await;
        if linux_owner {
            let r = exchange(&mut conn, call("discover_tools", &json!({}))).await;
            assert_eq!(
                r["error"]["data"]["execution_reason"],
                "owner_session_absent"
            );
        }
        // Wrong control role (`second` token 'b') is closed before ACK with zero effects.
        assert_eq!(
            send_arxq(&endpoint, 'b', br#"{"verb":"qualify"}"#).await,
            None
        );
        assert_eq!(arxq_qualify(&endpoint).await, Outcome::Qualified);
        let mut strict = connect(&endpoint).await;
        assert_all_seven_closed_zero_audit(&mut strict, &dir_path).await;

        let (act_bytes, act_digest) = fx.sign_activate(0x71, 600_000);
        assert_eq!(
            send_arxq(&endpoint, 'a', &act_bytes).await,
            Some(Outcome::Active)
        );
        assert_eq!(
            send_arxq(&endpoint, 'a', &act_bytes).await,
            Some(Outcome::Refused)
        );
        assert_eq!(tool_names(&mut strict).await, EXPECTED_ELEVEN);
        let mut fresh = connect(&endpoint).await;
        assert_eq!(tool_names(&mut fresh).await, EXPECTED_ELEVEN);
        if !selected_initial {
            assert_all_seven_closed_zero_audit(&mut conn, &dir_path).await;
        }
        let before_unknown = service_agent_activity_count(&dir_path);
        for forbidden in [
            "static_vm_get",
            "vm_template_build",
            "publish_site",
            "vm_run_script",
            "compose_backup",
            "vm_extend",
            "vm_snapshot_create",
        ] {
            assert_invalid(&exchange(&mut strict, call(forbidden, &json!({}))).await);
        }
        assert_eq!(service_agent_activity_count(&dir_path), before_unknown + 7);

        let rev_bytes = fx.sign_revoke(act_digest, 0x72);
        assert_eq!(
            send_arxq(&endpoint, 'a', &rev_bytes).await,
            Some(Outcome::Revoked)
        );
        assert_eq!(
            send_arxq(&endpoint, 'a', &rev_bytes).await,
            Some(Outcome::Revoked)
        );
        let mut after_rev = connect(&endpoint).await;
        assert_all_seven_closed_zero_audit(&mut after_rev, &dir_path).await;
        request.cancel();
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(Host::run(&mut app, request.clone(), &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Clean);
    assert!(reporter.running);
}

#[tokio::test]
async fn installed_closed_and_open_surface_all_four_composition_cells() {
    for (linux_owner, selected_initial) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        assert_composition_cell(linux_owner, selected_initial).await;
    }
}

async fn drive_release_predicate_checks(
    endpoint: &Endpoint,
    dir_path: &Path,
    fx: &ControlledEffects,
) {
    let mut raw = connect(endpoint).await;
    // Activation BEFORE qualification (no receipts) is refused with no pending queue!
    let (early_act, _) = fx.sign_activate(0x81, 60_000);
    assert_eq!(
        send_arxq(endpoint, 'a', &early_act).await,
        Some(Outcome::Refused)
    );
    assert_all_seven_closed_zero_audit(&mut raw, dir_path).await;

    assert_eq!(arxq_qualify(endpoint).await, Outcome::Qualified);
    let mut raw = connect(endpoint).await; // qualification turned the incarnation over
    let (act1, _) = fx.sign_activate(0x82, 10_000);
    assert_eq!(send_arxq(endpoint, 'a', &act1).await, Some(Outcome::Active));
    assert_eq!(tool_names(&mut raw).await.len(), 11);

    // 1. Policy clearance mismatch runs durable inverse: restoring policy pin MUST NOT reopen!
    fx.state.lock().unwrap().witnesses.policy_clearance_digest = hex32(0x99);
    assert_all_seven_closed_zero_audit(&mut raw, dir_path).await;
    fx.state.lock().unwrap().witnesses.policy_clearance_digest = hex32(0x14);
    assert_all_seven_closed_zero_audit(&mut raw, dir_path).await;

    let (act2, _) = fx.sign_activate(0x83, 10_000);
    assert_eq!(send_arxq(endpoint, 'a', &act2).await, Some(Outcome::Active));
    assert_eq!(tool_names(&mut raw).await.len(), 11);

    // 2. Exact UTC equality (now.utc_ms == expires_utc_ms) runs durable inverse; rolling back MUST NOT reopen!
    fx.advance_utc(10_000);
    assert_all_seven_closed_zero_audit(&mut raw, dir_path).await;
    fx.advance_utc(-1);
    assert_all_seven_closed_zero_audit(&mut raw, dir_path).await;

    let (act3, _) = fx.sign_activate(0x84, 10_000);
    assert_eq!(send_arxq(endpoint, 'a', &act3).await, Some(Outcome::Active));
    assert_eq!(tool_names(&mut raw).await.len(), 11);

    // 3. Exact monotonic equality runs durable inverse; rolling monotonic back MUST NOT reopen!
    fx.advance_mono(10_000);
    assert_all_seven_closed_zero_audit(&mut raw, dir_path).await;
    fx.advance_mono(-1);
    assert_all_seven_closed_zero_audit(&mut raw, dir_path).await;

    let (act4, _) = fx.sign_activate(0x85, 10_000);
    assert_eq!(send_arxq(endpoint, 'a', &act4).await, Some(Outcome::Active));
    assert_eq!(tool_names(&mut raw).await.len(), 11);

    // 4. Custody witness loss runs durable inverse; flipping custody back MUST NOT reopen!
    fx.state.lock().unwrap().witnesses.custody_intact = false;
    assert_all_seven_closed_zero_audit(&mut raw, dir_path).await;
    fx.state.lock().unwrap().witnesses.custody_intact = true;
    assert_all_seven_closed_zero_audit(&mut raw, dir_path).await;
}

#[tokio::test]
async fn installed_release_predicate_rejects_expiry_at_equality_mismatch_and_witness_loss() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x51));
    let mut hooks = injected(dir.path(), None);
    hooks.linux_owner = true;
    hooks.linux_test_peer = Some((UID, GID));
    hooks.linux_test_enrollment = Some((UID, GID));
    hooks.linux_test_effects = Some(effects.clone());
    let endpoint = hooks.endpoint.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let ready = Arc::new(Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let dir_path = dir.path().to_path_buf();
    let fx = effects.clone();
    let client = async {
        ready.notified().await;
        drive_release_predicate_checks(&endpoint, &dir_path, &fx).await;
        request.cancel();
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(Host::run(&mut app, request.clone(), &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Clean);
}

async fn drive_full_lifecycle(endpoint: &Endpoint, vm_db_path: &Path, fx: &ControlledEffects) {
    assert_eq!(arxq_qualify(endpoint).await, Outcome::Qualified);
    let (act, _) = fx.sign_activate(0x91, 600_000);
    assert_eq!(send_arxq(endpoint, 'a', &act).await, Some(Outcome::Active));
    let mut raw = connect(endpoint).await;

    // 1. Catalog sealed Ubuntu template
    let cat = vm_tool(&mut raw, "vm_catalog", json!({})).await;
    assert_eq!(cat["ok"], true);
    assert_eq!(cat["entries"][0]["guest"], "ubuntu");
    assert_eq!(cat["entries"][0]["state"], "sealed");
    let template = cat["entries"][0]["template_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(template, hex::encode(TEMPLATE_ID));

    // 2. Create clone -> inspect stopped VM
    let create = vm_tool(
        &mut raw,
        "vm_create",
        json!({"template_id": template, "request_id": fx.request_key(1), "ttl_s": 120}),
    )
    .await;
    let created_op = wait_terminal(&mut raw, create["operation_id"].as_str().unwrap()).await;
    assert_eq!(created_op["state"], "succeeded");
    let vm_id = created_op["vm_id"].as_str().unwrap().to_owned();
    let got = vm_tool(&mut raw, "vm_get", json!({"vm_id": vm_id})).await;
    assert_eq!(
        (&got["state"], &got["ready"]),
        (&json!("stopped"), &json!(false))
    );

    // 3. First Start -> Stop -> Restart with changed writable media
    for (req_idx, tool, expected_state, expected_ready) in [
        (2, "vm_start", "running", true),
        (3, "vm_stop", "stopped", false),
        (4, "vm_start", "running", true),
    ] {
        let resp = vm_tool(
            &mut raw,
            tool,
            json!({"vm_id": vm_id, "request_id": fx.request_key(req_idx)}),
        )
        .await;
        assert_eq!(resp["ok"], true, "{resp}");
        let done = wait_terminal(&mut raw, resp["operation_id"].as_str().unwrap()).await;
        assert_eq!(done["state"], "succeeded");
        let cur = vm_tool(&mut raw, "vm_get", json!({"vm_id": vm_id})).await;
        assert_eq!(cur["state"], expected_state);
        assert_eq!(cur["ready"], expected_ready);
    }

    {
        let boots = fx.counters.boot_history.lock().unwrap();
        assert_eq!(boots.len(), 2);
        assert_eq!(boots[0].vm, boots[1].vm);
        assert_ne!(boots[0].boot_id, boots[1].boot_id);
        let media = fx.counters.media_versions_on_boot.lock().unwrap();
        assert_eq!(
            *media,
            [1, 2],
            "restart must witness changed writable media"
        );
    }
    {
        let vm_db = rusqlite::Connection::open(vm_db_path).unwrap();
        let claim_scope: Id = vm_db
            .query_row(
                "SELECT claim_scope FROM installed_linux_vms LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        // Exercise the REAL native F-2a `RecordedPreparation::load` decoder on the published row!
        crate::vm::linux_storage::verify_recorded_preparation(&vm_db, claim_scope)
            .expect("published installed clone must decode through native F-2a preparation ledger");
        let run_epoch: i64 = vm_db
            .query_row("SELECT epoch FROM linux_test_run_v1 LIMIT 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(
            run_epoch, 2,
            "storage run epoch must advance 1 -> 2 on restart"
        );
    }

    // 6. Advance past TTL -> dedicated internal expiry scheduler reaps & tombstones!
    fx.advance(120_000);
    let expired = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let row = vm_tool(&mut raw, "vm_get", json!({"vm_id": vm_id})).await;
            if row["state"] == "expired" {
                return row;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("internal expiry scheduler must tombstone expired VM");
    assert_eq!(expired["cleanup"], "confirmed");
    assert!(expired["cleanup_activity_id"].as_i64().is_some());
    assert_eq!(fx.counters.disposes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn installed_full_lifecycle_restart_changed_media_and_ttl_expiry() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x61));
    let mut hooks = injected(dir.path(), None);
    hooks.linux_owner = true;
    hooks.linux_test_peer = Some((UID, GID));
    hooks.linux_test_enrollment = Some((UID, GID));
    hooks.linux_test_effects = Some(effects.clone());
    let endpoint = hooks.endpoint.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let ready = Arc::new(Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let fx = effects.clone();
    let vm_db_path = dir.path().join("linux-test/vm/activity.sqlite3");
    let client = async {
        ready.notified().await;
        drive_full_lifecycle(&endpoint, &vm_db_path, &fx).await;
        request.cancel();
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(Host::run(&mut app, request.clone(), &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Clean);
    assert_eq!(effects.counters.clones.load(Ordering::SeqCst), 1);
    assert_eq!(effects.counters.starts.load(Ordering::SeqCst), 2);
    assert_eq!(
        effects
            .counters
            .restart_re_attestations
            .load(Ordering::SeqCst),
        1,
        "restart must exercise real storage epoch & changed-media re-attestation"
    );
    // 1 explicit vm_stop + 1 TTL expiry graceful stop on the restarted live boot.
    assert_eq!(effects.counters.stops.load(Ordering::SeqCst), 2);
    let vm_db =
        rusqlite::Connection::open(dir.path().join("linux-test/vm/activity.sqlite3")).unwrap();
    let claims: i64 = vm_db
        .query_row("SELECT count(*) FROM vm_disk_claims", [], |r| r.get(0))
        .unwrap();
    assert_eq!(claims, 0);
    let live_runs: i64 = vm_db
        .query_row("SELECT count(*) FROM linux_test_run_v1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        live_runs, 0,
        "TTL expiry settlement must clear linux_test_run_v1 after confirmed disposal"
    );
    let disposals: i64 = vm_db
        .query_row("SELECT count(*) FROM linux_test_disposal_v1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(disposals, 1, "TTL expiry must settle F-2a disposal record");
    let alloc_state: String = vm_db
        .query_row(
            "SELECT state FROM linux_test_allocation_v1 WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(alloc_state, "settled");
}

#[tokio::test]
async fn installed_pristine_absent_startup_creates_zero_vm_databases_or_workers() {
    let dir = private_temp();
    let mut hooks = injected(dir.path(), None);
    hooks.linux_owner = true;
    hooks.linux_test_peer = Some((UID, GID));
    hooks.linux_test_staged_peer = Some((UID, GID, PRINCIPAL));
    let endpoint = hooks.endpoint.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let ready = Arc::new(Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let dir_path = dir.path().to_path_buf();
    let client = async {
        ready.notified().await;
        assert!(
            !dir_path.join("linux-test").exists(),
            "pristine absent startup must create zero linux-test state before readiness"
        );
        let mut raw = connect(&endpoint).await;
        assert_all_seven_closed_zero_audit(&mut raw, &dir_path).await;
        // Wrong control role ('b' = second) closes BEFORE ACK on inactive baseline.
        assert_eq!(
            send_arxq(&endpoint, 'b', br#"{"verb":"qualify"}"#).await,
            None
        );
        // Authenticated staged control peer on dormant inactive baseline passes peer auth,
        // receives ACK, and cleanly returns Outcome::Refused without creating any DB/workers!
        assert_eq!(
            send_arxq(&endpoint, 'a', br#"{"verb":"qualify"}"#).await,
            Some(Outcome::Refused)
        );
        // Ordinary tool still succeeds!
        let hosts = exchange(&mut raw, call("list_hosts", &json!({}))).await;
        assert!(hosts["result"].is_object());
        request.cancel();
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(Host::run(&mut app, request.clone(), &mut reporter), client)
    })
    .await
    .unwrap();
    assert_eq!(code, ExitCode::Clean);
    assert!(
        !dir.path().join("linux-test").exists(),
        "absent/disabled dormant startup must create ZERO linux-test dir, VM DB, live journal, or release DB"
    );
}
