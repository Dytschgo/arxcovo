//! The lean ADR 0096 addition end to end (2026-12-23), on the same host boot with the service
//! running: the actor refuses a Start between boot registration and reservation. Every backend
//! call runs through the service's real guest route over the runtime's one VM store: the
//! `ActorBackendProxy`, the service journal server and ledger, the store's guest journal and its
//! writer row, then the F-1 release, expiry disposal and storage settlement. Only the actor
//! session, its wire grants and the actor-side storage observation are scripted.
#![forbid(unsafe_code)]

use super::receipt_edges::{qualify_and_activate, run_installed_session};
use super::*;
use crate::{
    service::linux_test_installed::{
        clock::{KernelClock, PairedClock},
        protocol::{Scope, Verb},
    },
    vm::linux_installed::{
        ActorBackendProxy, ActorRpc, GrantIssuer, JournalServer, LedgerView, StorageSettlement,
        composed_server, dispose_through_records,
    },
};

/// The scripted actor session: it refuses every Start, and disposes unless it is lost.
#[derive(Default)]
struct Actor {
    starts: AtomicU64,
    disposes: AtomicU64,
    settlements: AtomicU64,
    /// Any other request (Release, Ready, Stop) reached the actor.
    other: AtomicU64,
    lost: AtomicBool,
    /// Hold the runtime's own VM store from inside the next refused Start.
    hold: Mutex<Option<StoreHold>>,
    /// When that hold took the store, and when its holder was about to let it go.
    held: Arc<Mutex<HoldTimes>>,
    /// When each Release (`GuestRecover`/`GuestForce`) reached the actor.
    releases: Arc<Mutex<Vec<std::time::Instant>>>,
    /// Answer Release with `Released` instead of refusing it.
    answer_released: AtomicBool,
    /// Dispose through a real nested journal request, recording each settled answer.
    nested: Mutex<Option<Vec<Option<bool>>>>,
}

/// The runtime's own VM store, held on another thread for at least `span` and until the first
/// Release reached the actor (so the proxy's local slice ran wholly inside the hold however late
/// it began), never past `cap`.
struct StoreHold {
    counters: Arc<LiveCounters>,
    span: Duration,
    cap: Duration,
}

#[derive(Default)]
struct HoldTimes {
    from: Option<std::time::Instant>,
    to: Option<std::time::Instant>,
}

impl Actor {
    /// Take the runtime's own VM store before the refused Start answers, so the proxy's local
    /// cancellation that follows meets a held store. Returns once the store is held.
    fn begin_hold(&self) -> anyhow::Result<()> {
        let Some(hold) = self.hold.lock().unwrap().take() else {
            return Ok(());
        };
        let store = hold
            .counters
            .permits
            .lock()
            .unwrap()
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("no runtime store"))?;
        let (taken, wait) = std::sync::mpsc::channel();
        let held = Arc::clone(&self.held);
        let releases = Arc::clone(&self.releases);
        std::thread::spawn(move || {
            let _ = store.transact(|_| {
                let from = std::time::Instant::now();
                held.lock().unwrap().from = Some(from);
                let _ = taken.send(());
                std::thread::sleep(hold.span);
                while releases.lock().unwrap().is_empty() && from.elapsed() < hold.cap {
                    std::thread::sleep(Duration::from_millis(5));
                }
                held.lock().unwrap().to = Some(std::time::Instant::now());
                Ok(())
            });
        });
        wait.recv_timeout(Duration::from_secs(5))
            .map_err(|_| anyhow::anyhow!("the runtime store was not free to hold"))
    }
}

impl ActorRpc for Actor {
    fn call(
        &self,
        verb: Verb,
        scope: Scope,
        body: Vec<u8>,
        _: Duration,
        journal: Option<&dyn JournalServer>,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        match verb {
            // A refusal: no status disposition, so nothing was started.
            Verb::GuestStart => {
                self.starts.fetch_add(1, Ordering::SeqCst);
                self.begin_hold()?;
                Ok((Verb::Observation, Vec::new()))
            }
            Verb::GuestRecover | Verb::GuestForce => {
                self.other.fetch_add(1, Ordering::SeqCst);
                self.releases
                    .lock()
                    .unwrap()
                    .push(std::time::Instant::now());
                if self.answer_released.load(Ordering::SeqCst) {
                    return Ok((Verb::Status, b"\"Released\"".to_vec()));
                }
                anyhow::bail!("{verb:?} reached the actor")
            }
            Verb::GuestDispose => {
                self.disposes.fetch_add(1, Ordering::SeqCst);
                anyhow::ensure!(!self.lost.load(Ordering::SeqCst), "actor lost");
                if let Some(seen) = self.nested.lock().unwrap().as_mut() {
                    let journal = journal.ok_or_else(|| anyhow::anyhow!("no journal"))?;
                    let settled = dispose_through_records(journal, scope, &body);
                    seen.push(settled);
                    anyhow::ensure!(settled == Some(true), "nested disposal {settled:?}");
                }
                Ok((Verb::Status, b"\"Disposed\"".to_vec()))
            }
            other => {
                self.other.fetch_add(1, Ordering::SeqCst);
                anyhow::bail!("{other:?} reached the actor")
            }
        }
    }

    fn control(
        &self,
        _: Verb,
        _: Scope,
        _: Vec<u8>,
        _: Duration,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        anyhow::bail!("no control lane in this fixture")
    }

    fn alive(&self) -> bool {
        !self.lost.load(Ordering::SeqCst)
    }
}

struct Grants;

impl GrantIssuer for Grants {
    fn issue(&self, _: &BootIdentity, _: u8, _: u64) -> Option<[u8; 101]> {
        Some([0x5a; 101])
    }
}

/// The actor-side storage observation after a disposal: gone and settled, counted.
struct Observed(Arc<Actor>);

impl StorageSettlement for Observed {
    fn settled(&self, _: &OfflineTestVm) -> (bool, bool) {
        self.0.settlements.fetch_add(1, Ordering::SeqCst);
        (true, true)
    }
}

/// The real route over each store the runtime opens.
fn route(actor: &Arc<Actor>) -> Route {
    route_over(actor, |store| composed_server(store, (UID, GID)).unwrap())
}

/// The real route with `journal` built over each store the runtime opens.
fn route_over(
    actor: &Arc<Actor>,
    journal: impl Fn(Arc<crate::store::vm::VmStore>) -> (Arc<dyn JournalServer>, Arc<dyn LedgerView>)
    + Send
    + Sync
    + 'static,
) -> Route {
    let actor = Arc::clone(actor);
    Box::new(move |store| {
        let journal = journal(store);
        let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
        Arc::new(ActorBackendProxy::new(
            actor.clone(),
            Arc::new(Grants),
            journal,
            Arc::new(Observed(actor.clone())),
            clock,
        ))
    })
}

fn count(db: &Path, sql: &str) -> i64 {
    read_only_db(db).query_row(sql, [], |r| r.get(0)).unwrap()
}

async fn create<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut BufReader<S>,
    fx: &ControlledEffects,
    key: u64,
) -> Value {
    let template = hex::encode(TEMPLATE_ID);
    let args = json!({"template_id": template, "request_id": fx.request_key(key), "ttl_s": 120});
    let created = vm_tool(raw, "vm_create", args).await;
    if created["ok"] != true {
        return created;
    }
    wait_terminal(raw, created["operation_id"].as_str().unwrap()).await
}

/// Through the real route: the refused Start's boot is released by cancelling its unused
/// permission (the actor is never asked to release); the clone keeps its storage, so a fresh
/// Create is Busy (this fixture's scripted custody; native custody refuses the held clone first,
/// so the shipping route answers STATE_UNAVAILABLE); expiry disposes the clone and discharges its
/// charge exactly once; then a fresh Create with a new key is admitted.
#[tokio::test]
async fn refusal_to_expiry_to_fresh_create() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x6d));
    let actor = Arc::new(Actor::default());
    *effects.counters.route.lock().unwrap() = Some(route(&actor));
    let db = dir.path().join("linux-test/vm/activity.sqlite3");
    let script = actor.clone();
    let code = run_installed_session(dir.path(), effects, |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xe1).await;
        let mut raw = connect(&endpoint).await;
        let first = create(&mut raw, &fx, 1).await;
        assert_eq!(first["state"], "succeeded", "{first}");
        let vm_id = first["vm_id"].as_str().unwrap().to_owned();
        let owner: (u32, u32) = read_only_db(&db)
            .query_row("SELECT uid,gid FROM installed_linux_enrollments", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(owner, (UID, GID), "the route attests the enrolled owner");

        let start = vm_tool(
            &mut raw,
            "vm_start",
            json!({"vm_id": vm_id, "request_id": fx.request_key(2)}),
        )
        .await;
        assert_eq!(start["ok"], true, "{start}");
        let failed = wait_terminal(&mut raw, start["operation_id"].as_str().unwrap()).await;
        assert_eq!(failed["state"], "failed", "{failed}");
        assert_eq!(script.starts.load(Ordering::SeqCst), 1);
        assert_eq!(script.other.load(Ordering::SeqCst), 0, "no actor Release");
        // No attempt, no media, no child: the boot is released by its cancelled permission.
        assert_eq!(
            count(&db, "SELECT count(*) FROM linux_test_guest_attempt_v1"),
            0
        );
        assert_eq!(fx.counters.starts.load(Ordering::SeqCst), 0);
        assert!(
            fx.counters
                .media_versions_on_boot
                .lock()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            count(&db, "SELECT state FROM linux_test_start_permit_v1"),
            3
        );
        assert_eq!(
            count(
                &db,
                "SELECT count(*) FROM linux_test_run_v1 WHERE release_owner IS NOT NULL"
            ),
            1
        );

        // The clone still holds its storage: a fresh Create is Busy before expiry.
        let early = create(&mut raw, &fx, 3).await;
        assert_eq!(early["reason"], "busy", "{early}");
        assert_eq!(script.disposes.load(Ordering::SeqCst), 0);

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
        .expect("expiry disposes the cancelled clone");
        assert_eq!(expired["cleanup"], "confirmed", "{expired}");
        assert_eq!(script.disposes.load(Ordering::SeqCst), 1);
        assert_eq!(
            script.settlements.load(Ordering::SeqCst),
            1,
            "one discharge"
        );
        for (sql, want) in [
            ("SELECT count(*) FROM vm_disk_claims", 0),
            ("SELECT count(*) FROM linux_test_run_v1", 0),
            ("SELECT count(*) FROM linux_test_start_permit_v1", 0),
            ("SELECT count(*) FROM linux_test_disposal_v1", 1),
            (
                "SELECT count(*) FROM linux_test_allocation_v1 WHERE state='settled'",
                1,
            ),
        ] {
            assert_eq!(count(&db, sql), want, "{sql}");
        }

        let fresh = create(&mut raw, &fx, 4).await;
        assert_eq!(fresh["state"], "succeeded", "{fresh}");
        assert_ne!(fresh["vm_id"], first["vm_id"]);
        assert_eq!(script.other.load(Ordering::SeqCst), 0);
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
}

/// Quarantined: the actor is lost before disposal. The cancelled clone is not disposed, keeps
/// its charge and its evidence, and a fresh Create stays Busy.
#[tokio::test]
async fn actor_loss_before_disposal_keeps_the_charge() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x6e));
    let actor = Arc::new(Actor::default());
    *effects.counters.route.lock().unwrap() = Some(route(&actor));
    let (root, db) = (
        dir.path().to_path_buf(),
        dir.path().join("linux-test/vm/activity.sqlite3"),
    );
    let script = actor.clone();
    let code = run_installed_session(dir.path(), effects, |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xe2).await;
        let mut raw = connect(&endpoint).await;
        let first = create(&mut raw, &fx, 1).await;
        assert_eq!(first["state"], "succeeded", "{first}");
        let vm_id = first["vm_id"].as_str().unwrap().to_owned();
        let start = vm_tool(
            &mut raw,
            "vm_start",
            json!({"vm_id": vm_id, "request_id": fx.request_key(2)}),
        )
        .await;
        let failed = wait_terminal(&mut raw, start["operation_id"].as_str().unwrap()).await;
        assert_eq!(failed["state"], "failed", "{failed}");

        script.lost.store(true, Ordering::SeqCst);
        fx.advance(120_000);
        wait_until("expiry tries to dispose the clone", || {
            script.disposes.load(Ordering::SeqCst) >= 1
        })
        .await;
        assert_eq!(
            script.settlements.load(Ordering::SeqCst),
            0,
            "nothing settled"
        );
        assert!(!vm_tombstone_committed(&root, &vm_id));
        assert_eq!(
            count(&db, "SELECT state FROM linux_test_start_permit_v1"),
            3
        );
        assert_eq!(count(&db, "SELECT count(*) FROM linux_test_run_v1"), 1);
        assert_eq!(
            count(&db, "SELECT count(*) FROM vm_disk_claims"),
            1,
            "charge kept"
        );
        let blocked = create(&mut raw, &fx, 3).await;
        assert_ne!(blocked["state"], "succeeded", "{blocked}");
        assert_eq!(count(&db, "SELECT count(*) FROM installed_linux_vms"), 1);
        request.cancel();
    })
    .await;
    assert_eq!(
        code,
        ExitCode::Store,
        "a clone whose disposal is unconfirmed never reports a clean stop"
    );
}

/// Whether public requests are fenced: a fenced runtime answers every VM tool with the closed
/// tool error (`unknown tool or arguments`), never a structured result.
async fn fenced<S: AsyncRead + AsyncWrite + Unpin>(raw: &mut BufReader<S>, vm_id: &str) -> bool {
    let reply = exchange(raw, call("vm_get", &json!({"vm_id": vm_id}))).await;
    if reply["result"]["structuredContent"]["ok"].is_boolean() {
        return false;
    }
    assert_eq!(
        reply["error"]["message"], "unknown tool or arguments",
        "{reply}"
    );
    true
}

/// Refuse a Start whose projection the test holds at `before_run_projection`, then let expiry
/// dispose the clone. Returns the VM and the projector's release handle.
async fn refuse_and_hold_projection<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut BufReader<S>,
    fx: &ControlledEffects,
    script: &Actor,
) -> (String, std::sync::mpsc::Sender<()>) {
    let first = create(raw, fx, 1).await;
    assert_eq!(first["state"], "succeeded", "{first}");
    let vm_id = first["vm_id"].as_str().unwrap().to_owned();
    let (entered, release) = fx.park("before_run_projection");
    let start = vm_tool(
        raw,
        "vm_start",
        json!({"vm_id": vm_id, "request_id": fx.request_key(2)}),
    )
    .await;
    assert_eq!(start["ok"], true, "{start}");
    tokio::task::spawn_blocking(move || entered.recv_timeout(Duration::from_secs(10)))
        .await
        .unwrap()
        .expect("the projector reaches its completion");
    assert_eq!(script.starts.load(Ordering::SeqCst), 1);
    (vm_id, release)
}

/// The projector runs only after expiry disposal finished: the Start reads Interrupted with
/// confirmed cleanup and its outbox row `settled`. The real projector accepts that exact
/// outcome without fencing, so a fresh Create is admitted and the service stops clean.
#[tokio::test]
async fn expiry_settles_before_the_refused_start_projects() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x6f));
    let actor = Arc::new(Actor::default());
    *effects.counters.route.lock().unwrap() = Some(route(&actor));
    let db = dir.path().join("linux-test/vm/activity.sqlite3");
    let script = actor.clone();
    let code = run_installed_session(dir.path(), effects, |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xe3).await;
        let mut raw = connect(&endpoint).await;
        let (vm_id, release) = refuse_and_hold_projection(&mut raw, &fx, &script).await;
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
        .expect("expiry disposes the refused clone while its projection waits");
        assert_eq!(expired["cleanup"], "confirmed", "{expired}");
        assert_eq!(
            count(
                &db,
                "SELECT count(*) FROM installed_linux_outbox WHERE kind='start' AND state='settled'"
            ),
            1,
            "expiry settled the Start's row first"
        );
        release.send(()).unwrap();
        // The released projector settles at once; give it ample time to fence if it would.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            !fenced(&mut raw, &vm_id).await,
            "the projection fenced the runtime"
        );
        let still = vm_tool(&mut raw, "vm_get", json!({"vm_id": vm_id})).await;
        assert_eq!(still["state"], "expired", "{still}");
        assert_eq!(
            count(
                &db,
                "SELECT count(*) FROM installed_linux_outbox WHERE kind='start' AND state='settled'"
            ),
            1,
            "the projection wrote nothing"
        );
        let fresh = create(&mut raw, &fx, 4).await;
        assert_eq!(fresh["state"], "succeeded", "not fenced: {fresh}");
        assert_eq!(script.disposes.load(Ordering::SeqCst), 1);
        assert_eq!(script.other.load(Ordering::SeqCst), 0, "no actor Release");
        request.cancel();
    })
    .await;
    assert_eq!(code, ExitCode::Clean);
}

/// A real conflict on the same path still fences: before the held projection runs, the Start's
/// activity is made Interrupted without any expiry (fixture tamper through the runtime's own
/// store: no product path writes that). The projector refuses it and the runtime fences every
/// public request, Create included.
#[tokio::test]
async fn a_conflicting_terminal_start_still_fences() {
    let dir = private_temp();
    let effects = Arc::new(ControlledEffects::new(0x70));
    let actor = Arc::new(Actor::default());
    *effects.counters.route.lock().unwrap() = Some(route(&actor));
    let db = dir.path().join("linux-test/vm/activity.sqlite3");
    let script = actor.clone();
    let _ = run_installed_session(dir.path(), effects, |endpoint, fx, request| async move {
        qualify_and_activate(&endpoint, &fx, 0xe4).await;
        let mut raw = connect(&endpoint).await;
        let (vm_id, release) = refuse_and_hold_projection(&mut raw, &fx, &script).await;
        let store = fx.counters.permits.lock().unwrap().upgrade().unwrap();
        let tampered = store
            .transact(|db| {
                Ok(db.execute(
                    "UPDATE activity SET status=3,cleanup_confirmed=0,finished_ms=started_ms,
                         terminal_order=(SELECT coalesce(max(terminal_order),0)+1 FROM activity)
                     WHERE action=3 AND status=0",
                    [],
                )?)
            })
            .unwrap();
        drop(store);
        assert_eq!(tampered, 1);
        assert!(
            !fenced(&mut raw, &vm_id).await,
            "open before the projection"
        );
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while !fenced(&mut raw, &vm_id).await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the conflicting projection fences public requests");
        let template = hex::encode(TEMPLATE_ID);
        let args = json!({"template_id": template, "request_id": fx.request_key(4), "ttl_s": 120});
        let blocked = exchange(&mut raw, call("vm_create", &args)).await;
        assert_eq!(
            blocked["error"]["message"], "unknown tool or arguments",
            "{blocked}"
        );
        assert_eq!(
            count(
                &db,
                "SELECT count(*) FROM installed_linux_outbox
                 WHERE kind='start' AND state IN ('settled','failed')"
            ),
            0,
            "nothing projected"
        );
        request.cancel();
    })
    .await;
}

mod unspent;
