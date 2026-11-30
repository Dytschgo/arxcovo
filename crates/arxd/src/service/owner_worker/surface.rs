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
/// result the lease withheld: `failed`, never `refused`, because it may have
/// run with side effects (ADR 0086 PR 5).
fn dispatched_metadata(request: Option<&crate::development::Request>, reason: Refusal) -> Metadata {
    let (reason, stop) = match reason {
        Refusal::Cancelled => (Reason::Shutdown, StopReason::Cancelled),
        _ => (Reason::Unavailable, StopReason::Failed),
    };
    let mut metadata = metadata(request, None, Some(reason));
    metadata.stop_reason = Some(stop);
    metadata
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
        }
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

    pub(crate) async fn call(
        &self,
        activity: Arc<Activity>,
        principal: &str,
        tool: &str,
        operation: Option<Operation>,
    ) -> Result<(i64, Result<Value, Failure>), Reason> {
        let admitted = self.admit()?;
        let lease = self.client().and_then(Client::capability);
        let row = {
            let (activity, principal, tool) =
                (activity.clone(), principal.to_owned(), tool.to_owned());
            blocking(move || activity.start_execution(&principal, &tool, IdentityMode::CurrentUser))
                .await?
        };
        let settings = self.settings.clone();
        let cancel = Shutdown::default();
        let _guard = CancelOnDrop(cancel.clone());
        let request = operation.as_ref().and_then(Operation::request).cloned();
        let pending = operation.map(|operation| {
            let lease = lease?;
            let pending = lease.submit(settings, operation, cancel)?;
            Ok::<_, Refusal>((lease, pending))
        });
        let task = tokio::spawn(async move {
            let _admitted = admitted;
            let Some(pending) = pending else {
                blocking(move || {
                    activity.finish_typed(
                        row,
                        Outcome::Rejected,
                        &metadata(None, None, Some(Reason::InvalidArguments)),
                    )
                })
                .await?;
                return Ok((row, Err(Failure::Executor(Reason::InvalidArguments))));
            };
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
            let (outcome, metadata, response) = match result {
                Ok(output) => {
                    let (value, outcome, metadata) = output.into_result(request.as_ref());
                    (outcome, metadata, Ok(value))
                }
                // Dispatched work may have run: never audit it as refused.
                Err(Failure::Worker(reason)) if dispatched => (
                    Outcome::Failed,
                    dispatched_metadata(request.as_ref(), reason),
                    Err(Failure::Worker(reason)),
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
                        metadata(request.as_ref(), None, Some(reason)),
                        Err(failure),
                    )
                }
            };
            // Released only after the terminal row commits.
            blocking(move || activity.finish_typed(row, outcome, &metadata)).await?;
            Ok((row, response))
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
