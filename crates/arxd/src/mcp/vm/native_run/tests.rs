use super::super::native_run::LiveLaunch;
use super::*;
use crate::vm::runtime::StopDisposition;
use crate::{
    store::vm::{
        self as store,
        native::{
            self,
            release::{Observed, Target},
        },
    },
    vm::{paths::FileIdentity, test_issuer::Installation},
};
use rusqlite::{OptionalExtension, params};
use std::sync::atomic::{AtomicBool, AtomicUsize};

// This harness is included from vm.rs, so name the child paths explicitly.
#[path = "tests/composed_start.rs"]
mod composed_start;
#[path = "tests/lifecycle.rs"]
mod lifecycle;
#[path = "tests/scripts.rs"]
mod scripts;

fn assert_admission_closed(h: &Harness) {
    let candidate = h.supervisor().candidate();
    assert!(
        candidate
            .dispatch(runtime::NativeMutation::Boot, |_| ())
            .is_err()
    );
    assert!(matches!(
        candidate.capability(),
        runtime::NativeCapability::Unavailable(_)
    ));
}

type BoundClone = (
    Id,
    crate::vm::PairSlots,
    [crate::vm::ArtifactEvidence; 2],
    native::Scope,
);

/// A stopped TEST clone whose clean released pair is bound to a native
/// workspace. Every later request goes through the closed dispatcher.
async fn bound_clone(h: &Harness, client: &Client) -> BoundClone {
    bound_clone_for_recipe(h, client, Controller::windows_recipe_id()).await
}

async fn bound_clone_for_recipe(h: &Harness, client: &Client, recipe: Id) -> BoundClone {
    let build = call(
        client,
        "vm_template_build",
        json!({
            "recipe_id":hex::encode(recipe), "request_id":key(500)
        }),
    )
    .await;
    assert_eq!(build["ok"], true, "{build}");
    h.hold_build.notify_one();
    let template =
        terminal_with_timeout_message(client, &build, "template build receipt did not settle")
            .await["template_id"]
            .clone();
    let create = call(
        client,
        "vm_create",
        json!({
            "template_id":template, "request_id":key(501)
        }),
    )
    .await;
    let cloned =
        terminal_with_timeout_message(client, &create, "clone receipt did not settle").await;
    assert_eq!(cloned["state"], "succeeded", "{cloned}");
    let vm = parse_id(cloned["vm_id"].as_str().unwrap()).unwrap();
    let supervisor = h.supervisor();
    let controller = &supervisor.controller;
    let store = controller.native_store();
    let (slots, pins, scope) = store
        .transact(|db| {
            let (slots, pins) = store::snapshot::active(db, vm, false)?.unwrap().pair;
            let generation = slots.disk.generation;
            let scope = native::Scope {
                generation,
                production: FileIdentity {
                    volume: pins[0].identity.volume,
                    file: [32; 16],
                },
                workspace: FileIdentity {
                    volume: pins[0].identity.volume,
                    file: pins[0].directory,
                },
                lease: FileIdentity {
                    volume: pins[0].identity.volume,
                    file: [33; 16],
                },
            };
            db.execute(
                "UPDATE vm_generations SET active=0 WHERE id=?1",
                [generation],
            )?;
            db.execute(
                "INSERT INTO vm_native_generations
             (generation,host,origin,protocol,volume,production,state,directory,lease)
            SELECT ?1,id,'clone',1,?2,?3,'bound',?4,?5 FROM vm_state_host",
                params![
                    generation,
                    scope.production.volume.to_be_bytes(),
                    scope.production.file,
                    scope.workspace.file,
                    scope.lease.file
                ],
            )?;
            for (slot, pin) in [slots.disk, slots.vars].into_iter().zip(pins) {
                db.execute(
                    "INSERT INTO vm_native_slots
                (generation,role,object_key,state,file,bytes,content_digest)
                VALUES (?1,?2,?3,'verified',?4,?5,?6)",
                    params![
                        generation,
                        slot.role,
                        slot.key,
                        pin.identity.file,
                        pin.pin.size,
                        pin.pin.sha256
                    ],
                )?;
            }
            db.execute(
                "UPDATE vm_generations SET active=1 WHERE id=?1",
                [generation],
            )?;
            Ok((slots, pins, scope))
        })
        .unwrap();
    // The fixture clone handler is now out of the request path. Every
    // subsequent request goes through the closed foreground dispatcher.
    supervisor.gate.lock().unwrap().fixture = None;
    assert_admission_closed(h);
    (vm, slots, pins, scope)
}

fn start_request(vm: Id, number: u64) -> Request<'static> {
    Request {
        principal: "alpha",
        vm,
        request_id: RequestId::parse(&key(number)).unwrap(),
        operation: Operation::Start,
        disk: DiskClaim::default(),
    }
}

fn operation_count(h: &Harness) -> i64 {
    h.supervisor()
        .controller
        .native_store()
        .transact(|db| Ok(db.query_row("SELECT count(*) FROM vm_operations", [], |r| r.get(0))?))
        .unwrap()
}

fn writer_epoch(h: &Harness, generation: Id) -> (Id, bool) {
    h.supervisor()
        .controller
        .native_store()
        .transact(|db| {
            Ok(db.query_row(
                "SELECT epoch,boot IS NOT NULL FROM vm_native_writer WHERE generation=?1",
                [generation],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .unwrap()
}

fn unresolved_epoch(h: &Harness, vm: Id) -> Option<(Id, Id)> {
    h.supervisor()
        .controller
        .native_store()
        .transact(|db| {
            Ok(db
                .query_row(
                    "SELECT g.id,r.epoch FROM vm_generations g
             JOIN vm_snapshot_release r ON r.generation=g.id
             WHERE g.vm_id=?1 AND g.active=1 AND r.disposition IS NULL",
                    [vm],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?)
        })
        .unwrap()
}

async fn windows_harness() -> Harness {
    Harness::start_configured(false, false, true, |fixture| fixture.windows_recipe = true).await
}

fn vm_state(h: &Harness, vm: Id) -> i64 {
    h.supervisor()
        .controller
        .native_store()
        .transact(|db| {
            Ok(
                db.query_row("SELECT state FROM vm_instances WHERE id=?1", [vm], |r| {
                    r.get(0)
                })?,
            )
        })
        .unwrap()
}

/// The synthetic Job origin of a fixture child's checked creation edge.
fn fixture_origin(scope: native::Scope) -> native::recovery::Origin {
    native::recovery::Origin {
        boot: [34; 32],
        database: FileIdentity {
            volume: scope.production.volume,
            file: [35; 16],
        },
        lock: FileIdentity {
            volume: scope.production.volume,
            file: [36; 16],
        },
    }
}

/// Holds a fixture teardown until the test has observed the projection.
/// Both signals are latched, so neither side can lose the other's wakeup.
#[derive(Default)]
struct TeardownBarrier {
    entered: AtomicBool,
    entered_signal: Notify,
    released: AtomicBool,
    release_signal: Notify,
}

impl TeardownBarrier {
    fn mark_entered(&self) {
        self.entered.store(true, Ordering::SeqCst);
        self.entered_signal.notify_waiters();
    }

    fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        self.release_signal.notify_waiters();
    }

    fn has_entered(&self) -> bool {
        self.entered.load(Ordering::SeqCst)
    }

    async fn wait_entered(&self) {
        Self::wait(&self.entered_signal, &self.entered).await;
    }

    async fn wait_release(&self) {
        Self::wait(&self.release_signal, &self.released).await;
    }

    async fn wait(signal: &Notify, latched: &AtomicBool) {
        let notified = signal.notified();
        tokio::pin!(notified);
        let _ = notified.as_mut().enable();
        if !latched.load(Ordering::SeqCst) {
            notified.await;
        }
    }
}

/// Unblocks the parked worker, the teardown barrier and both duplex peers on
/// every exit, including a panic, so a failed run can never hang its drop.
struct ComposedCleanup {
    start_gate: Option<std::sync::mpsc::Sender<()>>,
    alive: Arc<AtomicBool>,
    teardown: Arc<TeardownBarrier>,
    supervisor: Arc<Supervisor>,
    peers: [tokio::task::AbortHandle; 2],
}

impl ComposedCleanup {
    fn release_worker(&mut self) {
        if let Some(gate) = self.start_gate.take() {
            let _ = gate.send(());
        }
    }
}

impl Drop for ComposedCleanup {
    fn drop(&mut self) {
        drop(self.start_gate.take());
        self.alive.store(false, Ordering::SeqCst);
        for peer in &self.peers {
            peer.abort();
        }
        self.teardown.release();
        if std::thread::panicking() {
            // Wakes the ping loop and any bounded retry at once.
            self.supervisor.fence();
        }
    }
}

async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    let waited = tokio::time::timeout(Duration::from_secs(20), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "timed out waiting for {what}");
}

const BOOT_MS: u64 = 3_600_000;
const SELECTION_SEAL: crate::vm::qualification_record::Hash = [0xa1; 32];
const SELECTION_SCOPE: crate::vm::qualification_record::Hash = [0xb2; 32];
const SELECTION_OWNER: &str = "S-1-12-1-1-2-3-4";

/// A held TEST selection over the harness clock. The production issuer
/// body mints and consumes every script permit against the real ledger.
struct FixtureSelection<'a> {
    origin: Instant,
    revoked: &'a AtomicBool,
}

impl crate::vm::test_issuer::SelectedSource for FixtureSelection<'_> {
    fn seal_sha256(&self) -> crate::vm::qualification_record::Hash {
        SELECTION_SEAL
    }

    fn class(&self) -> crate::vm::qualification_record::Class {
        crate::vm::qualification_record::Class::Test
    }

    fn scope(&self) -> crate::vm::qualification_record::Hash {
        SELECTION_SCOPE
    }

    fn recipes(&self) -> crate::vm::qualification_record::TestRecipes {
        use crate::vm::qualification_record::RecipeIdentity;
        crate::vm::qualification_record::TestRecipes {
            ubuntu: RecipeIdentity {
                recipe_id: [0x11; 16],
                recipe_sha256: [1; 32],
            },
            windows: RecipeIdentity {
                recipe_id: Controller::windows_recipe_id(),
                recipe_sha256: [0x22; 32],
            },
        }
    }

    fn owner_matches(&self, configured: &str) -> bool {
        configured == SELECTION_OWNER
    }

    fn sample(
        &self,
        advance: &dyn Fn() -> Result<ClockReading, crate::vm::selection_epoch::Invalidation>,
    ) -> Result<crate::vm::selection_epoch::Sample, crate::vm::selection_epoch::Invalidation> {
        if self.revoked.load(Ordering::SeqCst) {
            return Err(crate::vm::selection_epoch::Invalidation::Confirmed(
                NativeRefusal::QualificationMissing,
            ));
        }
        let captured = Instant::now();
        let reading = advance()?;
        let elapsed = reading
            .monotonic
            .saturating_duration_since(self.origin)
            .as_millis();
        Ok(crate::vm::selection_epoch::Sample {
            captured,
            now: crate::vm::qualification_record::Instant2 {
                utc: u64::try_from(reading.utc_ms / 1_000).unwrap(),
                mono_ms: BOOT_MS + u64::try_from(elapsed).unwrap(),
            },
            boot_marker: [7; 32],
            reading,
        })
    }
}

fn selection_config() -> crate::config::TestQualificationSelection {
    let profile = json!({
        "enabled": true, "owner_sid": SELECTION_OWNER, "supervisor_sid": SELECTION_OWNER,
        "bundle": "E:/pinned bundle", "volume": "D:/", "state": "D:/test_vms/state",
        "disk_ceiling_bytes": 10_737_418_240_u64, "manifest": "qemu-11.1.3-windows-x64",
        "execution_profile": "current_user",
        "test_qualification": {
            "enrollment": "D:/private/enrollment.json", "dossier": "D:/private/dossier",
            "sha256": hex::encode(SELECTION_SEAL), "scope": hex::encode(SELECTION_SCOPE),
        },
    });
    crate::config::VmRuntimeProfile::parse(&serde_json::to_vec(&profile).unwrap())
        .unwrap()
        .test_qualification()
        .unwrap()
}

/// Opens a fresh selection epoch per dispatch, because the harness UTC
/// clock stands still, and delegates to the production issuer authorizer.
struct FixtureAuthorizer<'a> {
    controller: &'a Controller,
    revoked: &'a AtomicBool,
}

impl native_run::ScriptAuthorizer for FixtureAuthorizer<'_> {
    fn authorize(
        &self,
        worker: &PendingOperation,
        target: crate::vm::test_issuer::NativeTarget,
        script: &str,
        timeout_s: u32,
        cancel: &Shutdown,
    ) -> Result<crate::vm::runtime::ScriptAuthority, NativeRefusal> {
        let issuer = crate::vm::test_issuer::TestIssuer::open(
            &Installation::fixture(),
            self.controller,
            FixtureSelection {
                origin: Instant::now(),
                revoked: self.revoked,
            },
            &selection_config(),
        )?;
        issuer.authorize(worker, target, script, timeout_s, cancel)
    }
}

/// Holds the actual store connection on a worker until the test releases it.
/// Dropping the sender also unblocks the worker if an assertion panics.
struct LedgerRead {
    release: std::sync::mpsc::Sender<()>,
    done: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl LedgerRead {
    async fn hold(supervisor: Arc<Supervisor>) -> Self {
        let (entered, ready) = tokio::sync::oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        let done = tokio::task::spawn_blocking(move || {
            supervisor.controller.native_store().read_only(|_| {
                entered.send(()).unwrap();
                resume.recv_timeout(Duration::from_secs(10))?;
                Ok(())
            })
        });
        tokio::time::timeout(Duration::from_secs(5), ready)
            .await
            .unwrap()
            .unwrap();
        Self { release, done }
    }

    async fn release(self) {
        self.release.send(()).unwrap();
        self.done.await.unwrap().unwrap();
    }
}
