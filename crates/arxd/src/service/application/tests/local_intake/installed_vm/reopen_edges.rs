//! Dual-journal crash recovery (split #2). Each cut runs in a filtered child of this test
//! executable that exits at the cut without any graceful rollback; the parent then opens the
//! same on-disk VM, live and release journals through `InstalledTestRuntime::open`, twice.
#![forbid(unsafe_code)]

use super::drain_edges::open_direct;
use super::r2_edges::{ChildExit, in_child, read_framed_control_request, run_bounded_child};
use super::*;
use crate::service::linux_test_installed::{
    InstalledTestRuntime, IntakeBinding, runtime::ReplyLifecycle,
};
use crate::service::owner_cli::linux_test::Request as ControlRequest;
use crate::store::vm::installed_linux::StartReconciliationStatus as Recon;
use crate::vm::{Action, OperationStatus, Refusal, RequestId, Status};
use tokio_util::sync::CancellationToken;

const DIR_ENV: &str = "ARX_INSTALLED_REOPEN_DIR";
const CUT_LIMIT: Duration = Duration::from_mins(2);

/// Drives the real runtime directly with an authenticated strict binding.
pub(super) struct Driver {
    pub(super) runtime: Arc<InstalledTestRuntime>,
    pub(super) binding: IntakeBinding,
    pub(super) digest: [u8; 32],
    pub(super) fx: Arc<ControlledEffects>,
}

impl Driver {
    /// Open the runtime; with `activate`, finish any reopened inverse, then qualify and activate.
    pub(super) async fn open(dir: &Path, fx: Arc<ControlledEffects>, activate: Option<u8>) -> Self {
        let (selection, runtime) = open_direct(dir, &fx);
        let mut digest = [0; 32];
        if let Some(nonce) = activate {
            for _ in 0..200 {
                if runtime.release.pending_inverse().is_none() {
                    break;
                }
                runtime.poll_release_health().await;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Each ARXQ verb authenticates its own stream; qualification bumps the incarnation.
            let peer = || {
                runtime
                    .authenticate_control_peer(UID, GID, PRINCIPAL)
                    .unwrap()
            };
            let qualified = runtime
                .execute_control(&peer(), ControlRequest::Qualify)
                .await;
            assert_eq!(qualified, Outcome::Qualified);
            let peer = peer();
            let (bytes, signed) = fx.sign_activate(nonce, 600_000);
            let request = read_framed_control_request(&bytes).await;
            assert_eq!(
                runtime.execute_control(&peer, request).await,
                Outcome::Active
            );
            digest = signed;
        }
        let binding = selection
            .read()
            .authenticate(Some((UID, GID)), PRINCIPAL)
            .unwrap();
        Self {
            runtime,
            binding,
            digest,
            fx,
        }
    }

    pub(super) fn reply() -> Arc<ReplyLifecycle> {
        ReplyLifecycle::new(CancellationToken::new())
    }

    pub(super) fn key(&self, nonce: u64) -> RequestId {
        RequestId::parse(&self.fx.request_key(nonce)).unwrap()
    }

    /// Create a clone and wait until its create operation succeeds (published and stopped).
    pub(super) async fn create(&self, nonce: u64) -> Id {
        let reply = Self::reply();
        let created = self
            .runtime
            .admit_create(
                &self.binding,
                self.digest,
                (TEMPLATE_ID, self.key(nonce), 120),
                &reply,
            )
            .unwrap()
            .unwrap();
        assert!(reply.finalize());
        let done = self.terminal(created.0).await;
        assert_eq!(done.state, Status::Succeeded, "{done:?}");
        done.vm.unwrap()
    }

    /// Submit Start/Stop like the handler: admit, then finalize the reply.
    pub(super) fn submit(&self, action: Action, vm: Id, nonce: u64) -> Result<Id, Refusal> {
        let reply = Self::reply();
        let op = self
            .runtime
            .admit_start_stop(
                &self.binding,
                self.digest,
                (action, vm, self.key(nonce)),
                &reply,
            )
            .unwrap();
        assert!(reply.finalize());
        op
    }

    pub(super) fn status(&self, op: Id) -> OperationStatus {
        let scope = &self.runtime.scope;
        let read =
            self.runtime
                .controller
                .installed_operation(scope, op, |_| Ok::<(), Refusal>(()));
        read.unwrap().unwrap()
    }

    pub(super) async fn terminal(&self, op: Id) -> OperationStatus {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let status = self.status(op);
                if status.state != Status::Pending {
                    return status;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("operation terminal timeout")
    }

    pub(super) fn recon(&self, op: Id) -> Option<Recon> {
        let scope = &self.runtime.scope;
        let controller = &self.runtime.controller;
        controller
            .installed_start_reconciliation_status(scope, op)
            .unwrap()
    }

    pub(super) fn vm_state(&self, vm: Id) -> &'static str {
        self.runtime.get_vm(vm).unwrap().unwrap().state
    }

    pub(super) async fn close(self) {
        let by = TokioInstant::now() + Duration::from_secs(5);
        let _ = self.runtime.drain_within(by).await;
    }
}

fn fx_for(dir: &Path, invocation: u8) -> Arc<ControlledEffects> {
    Arc::new(ControlledEffects::new(invocation).with_media_root(dir.join("media")))
}

fn epochs(dir: &Path) -> Vec<(i64, Option<i64>)> {
    let db = rusqlite::Connection::open(dir.join("linux-test/vm/activity.sqlite3")).unwrap();
    let mut stmt = db
        .prepare("SELECT epoch, release_owner FROM linux_test_run_v1 ORDER BY epoch")
        .unwrap();
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    rows.map(Result::unwrap).collect()
}

fn activity_of(dir: &Path, op: Id) -> i64 {
    let db = rusqlite::Connection::open(dir.join("linux-test/vm/activity.sqlite3")).unwrap();
    let q = "SELECT activity_id FROM vm_operations WHERE operation_id=?1";
    db.query_row(q, [op], |r| r.get(0)).unwrap()
}

/// Identities the child records before its cut: VM, then every submitted operation.
fn record_ids(dir: &Path, ids: &[Id]) {
    let text: Vec<_> = ids.iter().map(hex::encode).collect();
    std::fs::write(dir.join("ids.txt"), text.join("\n")).unwrap();
}

fn read_ids(dir: &Path) -> Vec<Id> {
    let text = std::fs::read_to_string(dir.join("ids.txt")).unwrap();
    let decode = |l: &str| hex::decode(l).unwrap().try_into().unwrap();
    text.lines().map(decode).collect()
}

fn child_dir() -> PathBuf {
    PathBuf::from(std::env::var_os(DIR_ENV).expect("child dir"))
}

/// Run `name` as a child that must exit at its configured cut.
fn expect_cut(name: &str, dir: &Path) {
    let test = format!("{}::{name}", module_path!().split_once("::").unwrap().1);
    let exit = run_bounded_child(&test, dir, &[(DIR_ENV, dir.as_os_str())], CUT_LIMIT);
    let log = || std::fs::read_to_string(dir.join("child.log")).unwrap_or_default();
    assert!(
        matches!(exit, ChildExit::Exited(Some(CUT_EXIT))),
        "{name}: {exit:?}
{}",
        log()
    );
}

/// Child: create a clone, optionally run Start/Stop once, then cut the next Start at `point`.
async fn child_cut(point: &'static str, restart: bool) {
    let dir = child_dir();
    let d = Driver::open(&dir, fx_for(&dir, 0xc1), Some(0x61)).await;
    let vm = d.create(1).await;
    let mut ids = vec![vm];
    if restart {
        for (action, nonce) in [(Action::Start, 2), (Action::Stop, 3)] {
            let op = d.submit(action, vm, nonce).unwrap();
            assert_eq!(d.terminal(op).await.state, Status::Succeeded);
            ids.push(op);
        }
    }
    record_ids(&dir, &ids);
    *d.fx.counters.exit_at.lock().unwrap() = Some(point);
    let cut = d.submit(Action::Start, vm, 4);
    panic!("crash cut {point} was not reached: {cut:?}");
}

/// The one unsettled Start operation, read from the durable outbox while no runtime is open.
fn cut_start_op(dir: &Path) -> Id {
    let db = rusqlite::Connection::open(dir.join("linux-test/vm/activity.sqlite3")).unwrap();
    let q = "SELECT operation_id FROM installed_linux_outbox
             WHERE kind='start' AND state IN ('pending','dispatched')";
    db.query_row(q, [], |r| r.get(0)).unwrap()
}

/// Shared post-cut assertions for confirmed non-delivery on two genuine reopens.
async fn assert_non_delivery_twice(dir: &Path, op: Id, vm: Id, expect: &[(i64, Option<i64>)]) {
    for invocation in [0xc2, 0xc3] {
        let d = Driver::open(dir, fx_for(dir, invocation), None).await;
        assert_eq!(d.recon(op), Some(Recon::ConfirmedNonDelivery));
        let status = d.status(op);
        assert_eq!((status.state, status.vm), (Status::Interrupted, Some(vm)));
        assert_eq!(d.vm_state(vm), "stopped", "stopped restartable clone");
        assert_eq!(epochs(dir), expect);
        assert!(
            d.runtime
                .controller
                .installed_owned_vm(&d.runtime.scope, vm)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            d.fx.counters.starts.load(Ordering::SeqCst),
            0,
            "zero duplicate effects"
        );
        d.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_start_cut_reopens_without_unreleased_epoch() {
    if in_child() {
        return child_cut("after_storage_commit", false).await;
    }
    let dir = private_temp();
    expect_cut(
        "first_start_cut_reopens_without_unreleased_epoch",
        dir.path(),
    );
    let (vm, op) = (read_ids(dir.path())[0], cut_start_op(dir.path()));
    assert_eq!(
        epochs(dir.path()),
        [(1, None)],
        "the cut left the tentative epoch"
    );
    assert_non_delivery_twice(dir.path(), op, vm, &[]).await;

    // A fresh authorized Start on the same clone succeeds at the first epoch.
    let d = Driver::open(dir.path(), fx_for(dir.path(), 0xc4), Some(0x62)).await;
    let fresh = d.submit(Action::Start, vm, 9).unwrap();
    assert_eq!(d.terminal(fresh).await.state, Status::Succeeded);
    assert_eq!(epochs(dir.path()), [(1, None)]);
    assert_eq!(d.fx.counters.starts.load(Ordering::SeqCst), 1);
    d.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_cut_restores_prior_released_epoch_on_reopen() {
    if in_child() {
        return child_cut("after_storage_commit", true).await;
    }
    let dir = private_temp();
    expect_cut(
        "restart_cut_restores_prior_released_epoch_on_reopen",
        dir.path(),
    );
    let ids = read_ids(dir.path());
    let (vm, stop_op, op) = (ids[0], ids[2], cut_start_op(dir.path()));
    let owner = activity_of(dir.path(), stop_op);
    let prior = [(1, Some(owner))];
    assert_non_delivery_twice(dir.path(), op, vm, &prior).await;

    // Fresh restart on changed retained media succeeds at the next epoch.
    let d = Driver::open(dir.path(), fx_for(dir.path(), 0xc4), Some(0x62)).await;
    d.fx.adopt_clone_media(vm);
    let fresh = d.submit(Action::Start, vm, 9).unwrap();
    assert_eq!(d.terminal(fresh).await.state, Status::Succeeded);
    let last = epochs(dir.path()).last().copied();
    assert_eq!(last.map(|e| e.0), Some(2));
    assert_eq!(
        d.fx.counters.restart_re_attestations.load(Ordering::SeqCst),
        1
    );
    d.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_only_cut_finishes_the_never_delivered_intent() {
    if in_child() {
        return child_cut("after_admission", false).await;
    }
    let dir = private_temp();
    expect_cut(
        "admission_only_cut_finishes_the_never_delivered_intent",
        dir.path(),
    );
    let (vm, op) = (read_ids(dir.path())[0], cut_start_op(dir.path()));
    assert!(
        epochs(dir.path()).is_empty(),
        "no epoch was recorded for the intent"
    );
    assert_non_delivery_twice(dir.path(), op, vm, &[]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_commit_cut_projects_the_exact_run_without_a_second_launch() {
    if in_child() {
        return child_cut("after_live_commit", false).await;
    }
    let dir = private_temp();
    expect_cut(
        "live_commit_cut_projects_the_exact_run_without_a_second_launch",
        dir.path(),
    );
    let (vm, op) = (read_ids(dir.path())[0], cut_start_op(dir.path()));
    for invocation in [0xc2, 0xc3] {
        let d = Driver::open(dir.path(), fx_for(dir.path(), invocation), None).await;
        d.runtime.start_background();
        let settled = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(Recon::Completed { status }) = d.recon(op) {
                    return status;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("accepted run resumed and projected");
        assert_ne!(
            settled,
            Status::Succeeded,
            "no false readiness after the cut"
        );
        let released = epochs(dir.path());
        assert!(
            matches!(released.as_slice(), [(1, Some(_))]),
            "{released:?}"
        );
        assert_eq!(
            d.fx.counters.starts.load(Ordering::SeqCst),
            0,
            "no second launch"
        );
        assert_ne!(d.vm_state(vm), "running");
        d.close().await;
    }
}

/// Missing, mismatched or unreadable live journals never prove pre-delivery absence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn damaged_live_journal_retains_intent_epoch_and_charge() {
    type Damage = fn(&Path);
    if in_child() {
        return child_cut("after_storage_commit", false).await;
    }
    let damages: [(&str, Damage); 3] = [
        ("missing", |live| std::fs::remove_file(live).unwrap()),
        ("mismatched", |live| {
            let db = rusqlite::Connection::open(live).unwrap();
            db.execute("UPDATE test_live_vms SET generation=x'ff'", [])
                .unwrap();
        }),
        ("unreadable", |live| {
            let db = rusqlite::Connection::open(live).unwrap();
            db.execute("UPDATE test_live_vms SET phase='{'", [])
                .unwrap();
        }),
    ];
    for (label, damage) in damages {
        let dir = private_temp();
        expect_cut(
            "damaged_live_journal_retains_intent_epoch_and_charge",
            dir.path(),
        );
        let (vm, op) = (read_ids(dir.path())[0], cut_start_op(dir.path()));
        damage(&dir.path().join("linux-test/live.sqlite3"));
        for invocation in [0xc2, 0xc3] {
            let d = Driver::open(dir.path(), fx_for(dir.path(), invocation), None).await;
            let recon = d.recon(op);
            let intent = match recon {
                Some(Recon::Uncertain {
                    intent: Some(intent),
                }) => intent,
                other => panic!("{label}: fabricated proof {other:?}"),
            };
            assert_eq!(intent.tentative.epoch, 1, "{label}");
            assert_eq!(epochs(dir.path()), [(1, None)], "{label}: epoch retained");
            assert_eq!(d.status(op).state, Status::Pending, "{label}");
            assert!(d.check_closed(), "{label}: public admission fenced");
            assert_eq!(d.fx.counters.starts.load(Ordering::SeqCst), 0);
            let _ = vm;
            d.close().await;
        }
    }
}

impl Driver {
    fn check_closed(&self) -> bool {
        self.runtime.check_live_release(&self.binding).is_err()
    }
}
