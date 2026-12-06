//! Installed Linux owner admission and authenticated terminal receipts.
use super::{
    config::{LinuxOwnerCredential, ServiceConfig},
    executor::Request,
    layout::Layout,
    owner_linux::{
        Terminal,
        backend::{Backend, Host, Reply},
    },
    preflight::{ExecutionUnavailable as Unavailable, linux_owner_client},
};
use crate::{
    config::AuthenticatedAgent,
    development::Cancellation,
    store::{
        Activity, Outcome, Reason, StopReason, Tool,
        linux_owner::{LinuxOwnerEvidence, LinuxOwnerPin},
    },
};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex, OnceLock, TryLockError,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio_util::sync::CancellationToken;

const MAX_PENDING: usize = 8;

trait Mechanism: Send {
    fn owner(&self) -> LinuxOwnerCredential;
    fn matches_service(&self, layout: &Layout, config: &ServiceConfig) -> bool;
    fn preflight(&self) -> Result<(), Unavailable>;
    fn run(&self, request: Option<&Request>, cancel: &Cancellation, stop: &Cancellation) -> Reply;
    fn confirm_cleanup(&self) -> bool;
}

impl<H: Host> Mechanism for Backend<H>
where
    Self: Send,
{
    fn owner(&self) -> LinuxOwnerCredential {
        self.owner()
    }

    fn matches_service(&self, layout: &Layout, config: &ServiceConfig) -> bool {
        self.matches_service(layout, config)
    }

    fn preflight(&self) -> Result<(), Unavailable> {
        self.preflight()
    }

    fn run(&self, request: Option<&Request>, cancel: &Cancellation, stop: &Cancellation) -> Reply {
        self.run(request, cancel, stop)
    }

    fn confirm_cleanup(&self) -> bool {
        self.confirm_cleanup()
    }
}

/// Only the mechanism's successful qualification can supply an executor.
pub(crate) struct Qualified(Box<dyn Mechanism>);

impl<H: Host> From<Backend<H>> for Qualified
where
    Backend<H>: Send + 'static,
{
    fn from(backend: Backend<H>) -> Self {
        Self(Box::new(backend))
    }
}

struct Bound {
    backend: Qualified,
    refusal: Option<Unavailable>,
}

pub(crate) struct Execution {
    backend: OnceLock<Result<Mutex<Bound>, Unavailable>>,
    /// Refusal receipts can fail even when there is no bound backend.
    audit_failed: AtomicBool,
    stop: Cancellation,
    admitting: Mutex<Option<watch::Sender<()>>>,
    pending: Arc<Semaphore>,
    drained: watch::Receiver<()>,
}

impl Default for Execution {
    fn default() -> Self {
        let (admitting, drained) = watch::channel(());
        Self {
            backend: OnceLock::new(),
            audit_failed: AtomicBool::new(false),
            stop: Cancellation::default(),
            admitting: Mutex::new(Some(admitting)),
            pending: Arc::new(Semaphore::new(MAX_PENDING)),
            drained,
        }
    }
}

pub(crate) enum Operation {
    Invalid,
    Discover,
    Run(Request),
}

pub(crate) struct Refusal {
    pub(crate) id: Option<i64>,
    pub(crate) outcome: Outcome,
    pub(crate) reason: Reason,
    pub(crate) unavailable: Option<Unavailable>,
}

impl Refusal {
    fn unavailable(id: Option<i64>, reason: Unavailable) -> Self {
        Self {
            id,
            outcome: Outcome::Refused,
            reason: reason.stored_reason(),
            unavailable: Some(reason),
        }
    }

    fn storage() -> Self {
        Self {
            id: None,
            outcome: Outcome::Failed,
            reason: Reason::StorageFailed,
            unavailable: None,
        }
    }
}

struct CancelOnDrop(Cancellation);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

impl Execution {
    pub(in crate::service) fn preflight(
        &self,
        layout: &Layout,
        config: &ServiceConfig,
        qualify: impl FnOnce(&Cancellation) -> Result<Qualified, Unavailable>,
    ) {
        self.backend.get_or_init(|| {
            linux_owner_client(config)?;
            let backend = qualify(&self.stop)?;
            let refusal = if backend.0.matches_service(layout, config) {
                backend.0.preflight().err()
            } else {
                Some(Unavailable::PreflightFailed)
            };
            Ok(Mutex::new(Bound { backend, refusal }))
        });
    }

    pub(in crate::service) fn quarantine_startup(&self) {
        let _ = self.backend.set(Err(Unavailable::Quarantined));
    }

    fn backend(&self) -> Result<&Mutex<Bound>, Unavailable> {
        self.backend
            .get()
            .ok_or(Unavailable::OwnerSessionAbsent)?
            .as_ref()
            .map_err(|&reason| reason)
    }

    fn lock_backend(&self) -> Result<std::sync::MutexGuard<'_, Bound>, Unavailable> {
        self.backend()?.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => Unavailable::Busy,
            TryLockError::Poisoned(_) => Unavailable::Quarantined,
        })
    }

    fn lock_ready_backend(&self) -> Result<std::sync::MutexGuard<'_, Bound>, Unavailable> {
        let bound = self.lock_backend()?;
        if self.audit_failed.load(Ordering::Acquire) {
            return Err(Unavailable::Quarantined);
        }
        bound.refusal.map_or(Ok(bound), Err)
    }

    fn admission(&self) -> Result<(watch::Sender<()>, OwnedSemaphorePermit), Unavailable> {
        let admitting = self
            .admitting
            .lock()
            .map_err(|_| Unavailable::Quarantined)?
            .clone()
            .ok_or(Unavailable::Stopping)?;
        let permit = self
            .pending
            .clone()
            .try_acquire_owned()
            .map_err(|_| Unavailable::Busy)?;
        Ok((admitting, permit))
    }

    pub(crate) async fn capability(self: &Arc<Self>) -> Value {
        let owner = match self.admission() {
            Ok(admitted) => {
                let this = self.clone();
                tokio::task::spawn_blocking(move || {
                    let _admitted = admitted;
                    let bound = this.lock_ready_backend()?;
                    bound.backend.0.preflight()?;
                    Ok(bound.backend.0.owner())
                })
                .await
                .unwrap_or(Err(Unavailable::Quarantined))
            }
            Err(reason) => Err(reason),
        };
        json!({
            "available": owner.is_ok(),
            "reason": owner.err().map(Unavailable::as_str),
            "mode": "installed_linux_owner",
            "dedicated": false,
            "rights": owner.ok().map(|_| "standard"),
            "no_new_privileges": owner.ok().map(|_| true),
            "identity": owner.ok().map(identity),
        })
    }

    pub(in crate::service) fn close(&self) {
        self.stop.cancel();
        self.admitting.lock().expect("Linux owner admission").take();
    }

    pub(in crate::service) async fn drain(self: &Arc<Self>) -> bool {
        self.close();
        let _ = self.drained.clone().changed().await;
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            if this.audit_failed.load(Ordering::Acquire) {
                return false;
            }
            match this.lock_backend() {
                Ok(bound) => bound.backend.0.confirm_cleanup(),
                Err(Unavailable::Busy | Unavailable::Quarantined) => false,
                Err(_) => true,
            }
        })
        .await
        .unwrap_or(false)
    }

    pub(crate) fn start_call(
        self: &Arc<Self>,
        activity: Arc<Activity>,
        agent: Arc<AuthenticatedAgent>,
        tool: Tool,
        operation: Operation,
        request_cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Value, Refusal>> {
        let cancel = Cancellation::default();
        let cancel_on_drop = CancelOnDrop(cancel.clone());
        let this = self.clone();
        let request_cancel = request_cancel.clone();
        // The blocking task owns the receipt from start to commit even when
        // cancellation wins before the MCP handler polls the returned future.
        let worker = self.admission().map(|admitted| {
            tokio::task::spawn_blocking(move || {
                let _admitted = admitted;
                if request_cancel.is_cancelled() {
                    cancel.cancel();
                }
                let backend = this.lock_ready_backend();
                let result = match &backend {
                    Ok(bound) => execute(
                        &activity, &agent, tool, &operation, bound, &cancel, &this.stop,
                    ),
                    Err(reason) => refuse(&activity, &agent, tool, &operation, *reason),
                };
                if result
                    .as_ref()
                    .is_err_and(|r| r.reason == Reason::StorageFailed)
                {
                    this.audit_failed.store(true, Ordering::Release);
                }
                result
            })
        });
        async move {
            let _cancel_on_drop = cancel_on_drop;
            worker
                .map_err(|r| Refusal::unavailable(None, r))?
                .await
                .unwrap_or_else(|_| Err(Refusal::storage()))
        }
    }
}

fn identity(owner: LinuxOwnerCredential) -> Value {
    json!({"kind":"unix_uid","id":owner.uid().to_string(),"gid":owner.primary_gid()})
}

fn refuse(
    activity: &Activity,
    agent: &AuthenticatedAgent,
    tool: Tool,
    operation: &Operation,
    reason: Unavailable,
) -> Result<Value, Refusal> {
    let started = activity
        .start_linux_owner(agent, tool, None)
        .map_err(|_| Refusal::storage())?;
    if matches!(operation, Operation::Invalid) {
        return rejected(started);
    }
    let id = started
        .finish(Outcome::Refused, Some(reason.stored_reason()), None)
        .map_err(|_| Refusal::storage())?;
    Err(Refusal::unavailable(Some(id), reason))
}

fn rejected(
    started: crate::store::linux_owner::StartedLinuxOwnerActivity<'_>,
) -> Result<Value, Refusal> {
    let reason = Reason::InvalidArguments;
    let id = started
        .finish(Outcome::Rejected, Some(reason), None)
        .map_err(|_| Refusal::storage())?;
    Err(Refusal {
        id: Some(id),
        outcome: Outcome::Rejected,
        reason,
        unavailable: None,
    })
}

fn execute(
    activity: &Activity,
    agent: &AuthenticatedAgent,
    tool: Tool,
    operation: &Operation,
    bound: &Bound,
    cancel: &Cancellation,
    stop: &Cancellation,
) -> Result<Value, Refusal> {
    let backend = &bound.backend.0;
    let owner = backend.owner();
    let pin =
        LinuxOwnerPin::new(owner.uid(), owner.primary_gid()).map_err(|_| Refusal::storage())?;
    let started = activity
        .start_linux_owner(agent, tool, Some(pin))
        .map_err(|_| Refusal::storage())?;
    let request = match operation {
        Operation::Invalid => return rejected(started),
        Operation::Discover => None,
        Operation::Run(request) => Some(request),
    };
    let reply = if cancel.is_cancelled() {
        Reply::CancelledBeforeSpawn
    } else {
        backend.run(request, cancel, stop)
    };
    match reply {
        Reply::NotInvoked => rejected(started),
        Reply::Refused(reason) => {
            let id = started
                .finish(Outcome::Refused, Some(reason.stored_reason()), None)
                .map_err(|_| Refusal::storage())?;
            Err(Refusal::unavailable(Some(id), reason))
        }
        Reply::CancelledBeforeSpawn => {
            let reason = Reason::ExecutionFailed;
            let evidence = LinuxOwnerEvidence {
                stop: Some(StopReason::Cancelled),
                ..LinuxOwnerEvidence::default()
            };
            let id = started
                .finish(Outcome::Failed, Some(reason), Some(evidence))
                .map_err(|_| Refusal::storage())?;
            Err(Refusal {
                id: Some(id),
                outcome: Outcome::Failed,
                reason,
                unavailable: None,
            })
        }
        Reply::Finished(terminal) => complete(started, terminal, request, owner),
    }
}

fn complete(
    started: crate::store::linux_owner::StartedLinuxOwnerActivity<'_>,
    terminal: Terminal,
    request: Option<&Request>,
    owner: LinuxOwnerCredential,
) -> Result<Value, Refusal> {
    let evidence = &terminal.evidence;
    let reason = evidence.reason;
    let success = reason.is_none()
        && evidence.stop_reason == Some(StopReason::Exited)
        && evidence.exit_code == Some(0);
    let outcome = if success {
        Outcome::Succeeded
    } else {
        Outcome::Failed
    };
    let id = started
        .finish(outcome, reason, Some(terminal.receipt()))
        .map_err(|_| Refusal::storage())?;
    if let Some(reason) = reason {
        return Err(Refusal {
            id: Some(id),
            outcome,
            reason,
            unavailable: terminal.fault(),
        });
    }
    let mut response = json!({
        "activity_id":id,
        "outcome":outcome.as_str(),
        "execution_mode":"installed_linux_owner",
        "observed_identity":identity(owner),
        "stop_reason":evidence.stop_reason,
        "exit_code":evidence.exit_code,
        "tree_boundary":evidence.tree_boundary,
        "cleanup_confirmed":evidence.cleanup_confirmed,
    });

    if let Some(request) = request {
        let mut output = terminal.command_output(request.output_bytes);
        response["stdout"] = output["stdout"].take();
        response["stderr"] = output["stderr"].take();
    } else {
        let tools = terminal.into_tools().ok_or(Refusal {
            id: Some(id),
            outcome,
            reason: Reason::ExecutionFailed,
            unavailable: None,
        })?;
        response["tools"] = json!(tools);
    }
    Ok(response)
}
