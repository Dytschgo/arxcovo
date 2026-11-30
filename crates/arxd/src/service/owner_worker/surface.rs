use super::{Client, Operation, Refusal, Settings, metadata, vm::VmOperation, vm::VmOutput};
use crate::{
    service::Shutdown,
    store::{Activity, IdentityMode, Metadata, Outcome, Reason, StopReason},
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::watch;

/// Owner-profile authority published to the service's read and execution
/// surfaces. The MCP pipe remains the only service route for execution; VM
/// tools and the dashboard VM catalog ride the same lease (ADR 0086 PR 5).
pub(crate) struct OwnerExecution {
    client: OnceLock<Client>,
    settings: Settings,
    admitting: Mutex<Option<watch::Sender<()>>>,
    drained: watch::Receiver<()>,
    /// Stalls the next start insert, to witness cancellation during it.
    #[cfg(test)]
    start_hold: Mutex<Option<StartHold>>,
}

/// One owner execution's caller-visible result. `outcome` is the terminal
/// outcome committed to the request's audit row before this is released.
#[derive(Debug)]
pub(crate) struct Called {
    pub(crate) id: i64,
    pub(crate) outcome: Outcome,
    pub(crate) result: Result<Value, Failure>,
}

/// Test-only: signals `entered` inside the blocking start insert, then
/// waits for `release` before the insert runs.
#[cfg(test)]
pub(crate) struct StartHold {
    pub(crate) entered: tokio::sync::oneshot::Sender<()>,
    pub(crate) release: std::sync::mpsc::Receiver<()>,
}

#[derive(Debug)]
pub(crate) enum Failure {
    Worker(Refusal),
    Executor(Reason),
}

/// A VM request's failure. `dispatched` is true when the request may have
/// reached the worker before the failure, so a VM mutation may have applied;
/// the caller can resolve it with the same `request_id`.
#[derive(Debug)]
pub(crate) struct VmFailure {
    pub(crate) failure: Failure,
    pub(crate) dispatched: bool,
}

struct CancelOnDrop(Shutdown);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// The terminal row of a request that may have reached the worker but whose
/// result is a failure: `failed`, never `refused`, because it may have run
/// with side effects (ADR 0086 PR 5). A worker refusal sampled by the lease
/// and a typed failure the worker returned (for example a cleanup it could
/// not confirm after the command ran) are both dispatched failures: neither
/// proves the command never started.
fn dispatched_metadata(
    request: Option<&crate::development::Request>,
    failure: &Failure,
) -> Metadata {
    let (reason, stop) = match *failure {
        Failure::Worker(Refusal::Cancelled) | Failure::Executor(Reason::Shutdown) => {
            (Reason::Shutdown, StopReason::Cancelled)
        }
        Failure::Worker(_) => (Reason::Unavailable, StopReason::Failed),
        Failure::Executor(reason) => (reason, StopReason::Failed),
    };
    let mut metadata = metadata(request, None, Some(reason));
    metadata.stop_reason = Some(stop);
    metadata
}

/// The terminal outcome, audit metadata and caller result of one execution.
/// `refused` is reserved for a request that never reached the worker; once it
/// may have, every failure is `failed`.
fn terminal(
    result: Result<super::protocol::Output, Failure>,
    dispatched: bool,
    request: Option<&crate::development::Request>,
) -> (Outcome, Metadata, Result<Value, Failure>) {
    match result {
        Ok(output) => {
            let (value, outcome, metadata) = output.into_result(request);
            (outcome, metadata, Ok(value))
        }
        // Dispatched work may have run: never audit it as refused.
        Err(failure) if dispatched => (
            Outcome::Failed,
            dispatched_metadata(request, &failure),
            Err(failure),
        ),
        Err(failure) => {
            let reason = match failure {
                Failure::Worker(Refusal::Busy) => Reason::Busy,
                Failure::Worker(Refusal::Cancelled) => Reason::Shutdown,
                Failure::Worker(_) => Reason::Unavailable,
                Failure::Executor(reason) => reason,
            };
            (
                Outcome::Refused,
                metadata(request, None, Some(reason)),
                Err(failure),
            )
        }
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> Result<T, Reason> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| Reason::StorageFailed)?
        .map_err(|_| Reason::StorageFailed)
}

impl OwnerExecution {
    pub(crate) fn new(settings: Settings) -> Self {
        let (admitting, drained) = watch::channel(());
        Self {
            client: OnceLock::new(),
            settings,
            admitting: Mutex::new(Some(admitting)),
            drained,
            #[cfg(test)]
            start_hold: Mutex::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn hold_next_start(&self, hold: StartHold) {
        *self.start_hold.lock().expect("start hold") = Some(hold);
    }

    pub(crate) fn attach(&self, client: Client) {
        assert!(
            self.client.set(client).is_ok(),
            "one broker per service run"
        );
    }

    fn client(&self) -> Result<&Client, Refusal> {
        self.client.get().ok_or(Refusal::OwnerSessionAbsent)
    }

    pub(crate) fn capability(&self) -> Value {
        let refusal = self
            .client()
            .and_then(Client::capability)
            .err()
            .map(Refusal::as_str);
        json!({
            "available":refusal.is_none(),
            "reason":refusal,
            "mode":"current_user",
            "claim":crate::development::CURRENT_USER_CLAIM,
            "dedicated":false,
            "isolation":false,
            "rights":null,
        })
    }

    pub(crate) fn dashboard_refusal(&self) -> Refusal {
        self.client()
            .map_or_else(|reason| reason, Client::dashboard_refusal)
    }

    /// Whether the protected service config names an owner VM config. Without
    /// one the service lists no VM tools and the dashboard shows no VMs.
    pub(crate) fn vm_configured(&self) -> bool {
        self.settings.vm_config.is_some()
    }

    pub(crate) fn close(&self) {
        self.admitting.lock().expect("owner admission").take();
    }

    pub(crate) async fn drain(&self) {
        self.close();
        let _ = self.drained.clone().changed().await;
    }

    fn admit(&self) -> Result<watch::Sender<()>, Reason> {
        self.admitting
            .lock()
            .expect("owner admission")
            .clone()
            .ok_or(Reason::Shutdown)
    }

    /// One owner execution with its audit row. A single detached task owns
    /// the admission, the start insert, the submission and the terminal
    /// commit from before the start insert on. The caller's future holds
    /// only the cancellation guard: dropping it (an MCP cancellation) cancels
    /// the request but can neither strand a `started` row nor release the
    /// admission drain waits on while an audit write is still running. A
    /// cancellation before submission refuses it before any frame is sent.
    ///
    /// `cancelled` samples the caller's own cancellation (the MCP request
    /// context), not only the drop of this future: the select that races this
    /// call against cancellation may poll it first even when the request is
    /// already cancelled. A request already cancelled is terminal here, before
    /// admission: no row, no admission and no frame (`Err(Shutdown)`). A
    /// cancellation observed after the start insert and before submission
    /// refuses the row and sends nothing.
    pub(crate) async fn call(
        &self,
        activity: Arc<Activity>,
        principal: &str,
        tool: &str,
        operation: Option<Operation>,
        cancelled: impl Fn() -> bool + Send + 'static,
    ) -> Result<Called, Reason> {
        if cancelled() {
            return Err(Reason::Shutdown);
        }
        let admitted = self.admit()?;
        let lease = self.client().and_then(Client::capability);
        let settings = self.settings.clone();
        let cancel = Shutdown::default();
        let _guard = CancelOnDrop(cancel.clone());
        let (principal, tool) = (principal.to_owned(), tool.to_owned());
        #[cfg(test)]
        let hold = self.start_hold.lock().expect("start hold").take();
        let task = tokio::spawn(async move {
            let _admitted = admitted;
            let row = {
                let activity = activity.clone();
                blocking(move || {
                    #[cfg(test)]
                    if let Some(StartHold { entered, release }) = hold {
                        let _ = entered.send(());
                        let _ = release.recv();
                    }
                    activity.start_execution(&principal, &tool, IdentityMode::CurrentUser)
                })
                .await?
            };
            let request = operation.as_ref().and_then(Operation::request).cloned();
            let Some(operation) = operation else {
                blocking(move || {
                    activity.finish_typed(
                        row,
                        Outcome::Rejected,
                        &metadata(None, None, Some(Reason::InvalidArguments)),
                    )
                })
                .await?;
                return Ok(Called {
                    id: row,
                    outcome: Outcome::Rejected,
                    result: Err(Failure::Executor(Reason::InvalidArguments)),
                });
            };
            // Submission samples the caller's cancellation: a caller that
            // cancelled or stopped waiting during the start insert is refused
            // here, before the broker can take the call or write a frame.
            if cancelled() {
                cancel.cancel();
            }
            let pending = lease.and_then(|lease| {
                let pending = lease.submit(settings, operation, cancel)?;
                Ok::<_, Refusal>((lease, pending))
            });
            let (result, dispatched) = match pending {
                Ok((lease, mut pending)) => {
                    let result = pending
                        .result(&lease)
                        .await
                        .map_err(Failure::Worker)
                        .and_then(|result| result.map_err(Failure::Executor));
                    // The terminal decision: a revocation sampled here
                    // withholds the result; the commit then runs off the lock.
                    let result = result
                        .and_then(|output| lease.check().map(|()| output).map_err(Failure::Worker));
                    (result, pending.dispatched())
                }
                Err(reason) => (Err(Failure::Worker(reason)), false),
            };
            let (outcome, metadata, response) = terminal(result, dispatched, request.as_ref());
            // Released only after the terminal row commits.
            blocking(move || activity.finish_typed(row, outcome, &metadata)).await?;
            Ok(Called {
                id: row,
                outcome,
                result: response,
            })
        });
        task.await.map_err(|_| Reason::ExecutionFailed)?
    }

    /// One VM request through the lease: a forwarded MCP VM tool or the
    /// dashboard catalog. It writes no service activity row: the service's
    /// activity vocabulary is execution-only, and the VM controller audits
    /// every VM tool in the owner's VM state. A disarmed, absent or revoked
    /// worker refuses with its specific reason; nothing queues or falls back.
    pub(crate) async fn vm(&self, operation: VmOperation) -> Result<VmOutput, VmFailure> {
        let refused = |failure| VmFailure {
            failure,
            dispatched: false,
        };
        let admitted = self
            .admit()
            .map_err(|reason| refused(Failure::Executor(reason)))?;
        let lease = self
            .client()
            .and_then(Client::capability)
            .map_err(|reason| refused(Failure::Worker(reason)))?;
        // A caller that stops waiting does not cancel a VM request: the task
        // below owns it to completion and discards a late reply, so a client
        // disconnect never revokes the launch that hosts the owner's VMs.
        let cancel = Shutdown::default();
        let guard = CancelOnDrop(cancel.clone());
        let mut pending = lease
            .submit(self.settings.clone(), Operation::Vm(operation), cancel)
            .map_err(|reason| refused(Failure::Worker(reason)))?;
        let task = tokio::spawn(async move {
            let _admitted = admitted;
            let _guard = guard;
            let result = pending
                .result(&lease)
                .await
                .map_err(Failure::Worker)
                .and_then(|result| result.map_err(Failure::Executor))
                .and_then(|output| output.into_vm().ok_or(Failure::Worker(Refusal::Protocol)));
            result.map_err(|failure| VmFailure {
                failure,
                dispatched: pending.dispatched(),
            })
        });
        task.await.unwrap_or(Err(VmFailure {
            failure: Failure::Executor(Reason::ExecutionFailed),
            dispatched: true,
        }))
    }
}
