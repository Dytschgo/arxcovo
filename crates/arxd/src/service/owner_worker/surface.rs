use super::{Client, Operation, Refusal, Settings, metadata};
use crate::{
    service::Shutdown,
    store::{Activity, IdentityMode, Outcome, Reason},
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::watch;

/// Owner-profile authority published to the service's read and execution
/// surfaces. The MCP pipe remains the only service route for dispatch.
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

struct CancelOnDrop(Shutdown);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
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

    pub(crate) fn close(&self) {
        self.admitting.lock().expect("owner admission").take();
    }

    pub(crate) async fn drain(&self) {
        self.close();
        let _ = self.drained.clone().changed().await;
    }

    pub(crate) async fn call(
        &self,
        activity: Arc<Activity>,
        principal: &str,
        tool: &str,
        operation: Option<Operation>,
    ) -> Result<(i64, Result<Value, Failure>), Reason> {
        let admitted = self
            .admitting
            .lock()
            .expect("owner admission")
            .clone()
            .ok_or(Reason::Shutdown)?;
        let lease = self.client().and_then(Client::capability);
        let row = activity
            .start_execution(principal, tool, IdentityMode::CurrentUser)
            .map_err(|_| Reason::StorageFailed)?;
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
                activity
                    .finish_typed(
                        row,
                        Outcome::Rejected,
                        &metadata(None, None, Some(Reason::InvalidArguments)),
                    )
                    .map_err(|_| Reason::StorageFailed)?;
                return Ok((row, Err(Failure::Executor(Reason::InvalidArguments))));
            };
            let result = match pending {
                Ok((lease, pending)) => pending
                    .result(&lease)
                    .await
                    .map_err(Failure::Worker)
                    .and_then(|result| {
                        result
                            .map(|output| (lease, output))
                            .map_err(Failure::Executor)
                    }),
                Err(reason) => Err(Failure::Worker(reason)),
            };
            let failure = match result {
                Ok((lease, output)) => {
                    let (value, outcome, metadata) = output.into_result(request.as_ref());
                    match lease.complete(|| activity.finish_typed(row, outcome, &metadata)) {
                        Ok(commit) => {
                            commit.map_err(|_| Reason::StorageFailed)?;
                            return Ok((row, Ok(value)));
                        }
                        Err(reason) => Failure::Worker(reason),
                    }
                }
                Err(failure) => failure,
            };
            let reason = match failure {
                Failure::Worker(Refusal::Busy) => Reason::Busy,
                Failure::Worker(Refusal::Cancelled) => Reason::Shutdown,
                Failure::Worker(_) => Reason::Unavailable,
                Failure::Executor(reason) => reason,
            };
            activity
                .finish_typed(
                    row,
                    Outcome::Refused,
                    &metadata(request.as_ref(), None, Some(reason)),
                )
                .map_err(|_| Reason::StorageFailed)?;
            Ok((row, Err(failure)))
        });
        task.await.map_err(|_| Reason::ExecutionFailed)?
    }
}
