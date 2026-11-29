//! The idle broker offers a one-use rendezvous for its verified launch.
//! Revoking the launch closes the rendezvous before process cleanup.
use super::{Refusal, ToService, ToWorker, WorkerState, protocol};
use crate::service::Shutdown;
use std::sync::{Arc, Mutex};
use tokio::sync::{oneshot, watch};

#[derive(Clone)]
pub(crate) struct Client {
    pub(super) state: watch::Receiver<WorkerState>,
}

impl Client {
    fn ready(&self) -> Result<Lease, Refusal> {
        if self.state.has_changed().is_err() {
            return Err(Refusal::OwnerSessionAbsent);
        }
        match &*self.state.borrow() {
            WorkerState::Absent(reason) => Err(*reason),
            WorkerState::Ready { lease, .. } => {
                lease.check()?;
                Ok(lease.clone())
            }
        }
    }

    pub(crate) fn capability(&self) -> Result<Lease, Refusal> {
        let lease = self.ready()?;
        if !lease.0.armed {
            return Err(Refusal::DispatchUnverified);
        }
        Ok(lease)
    }

    pub(crate) fn dashboard_refusal(&self) -> Refusal {
        self.ready().err().unwrap_or(Refusal::DashboardIsolation)
    }
}

#[derive(Clone)]
pub(crate) struct Lease(Arc<Launch>);

struct Launch {
    armed: bool,
    slot: Mutex<Slot>,
}

#[derive(Default)]
struct Slot {
    revoked: Option<Refusal>,
    idle: Option<oneshot::Sender<Call>>,
}

impl PartialEq for Lease {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for Lease {}
impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Lease(..)")
    }
}

/// Held solely by the broker after the verified hello and final token check.
/// Clones of the lease are inseparable from that pipe, token and launch nonce.
pub(super) struct Authority {
    pub(super) lease: Lease,
}
impl Authority {
    pub(super) fn new(armed: bool) -> Self {
        Self {
            lease: Lease(Arc::new(Launch {
                armed,
                slot: Mutex::default(),
            })),
        }
    }

    pub(super) fn offer(&self) -> oneshot::Receiver<Call> {
        let (send, receive) = oneshot::channel();
        if self.lease.0.armed {
            let mut slot = self.lease.0.slot.lock().expect("owner slot");
            if slot.revoked.is_none() {
                slot.idle = Some(send);
            }
        }
        receive
    }

    /// Withdraw admission before a ping or shutdown. If a caller already
    /// took the offer, the broker owns that call and resolves it first.
    pub(super) fn withdraw(&self) {
        self.lease.0.slot.lock().expect("owner slot").idle.take();
    }

    pub(super) fn revoke(&self, reason: Refusal) {
        self.lease.revoke(reason);
    }
}
impl Drop for Authority {
    fn drop(&mut self) {
        self.revoke(Refusal::WorkerExited);
    }
}

type Reply = Result<Result<protocol::Output, crate::store::Reason>, Refusal>;

pub(super) struct Pending(oneshot::Receiver<Reply>);
impl Pending {
    pub(super) async fn result(self, lease: &Lease) -> Reply {
        let result = self.0.await;
        lease.check()?;
        result.unwrap_or(Err(Refusal::WorkerExited))
    }
}

pub(super) struct Call {
    pub(super) settings: protocol::Settings,
    pub(super) operation: protocol::Operation,
    pub(super) reply: oneshot::Sender<Reply>,
    pub(super) cancel: Shutdown,
}

impl Lease {
    pub(super) fn revoke(&self, reason: Refusal) {
        let mut slot = self.0.slot.lock().expect("owner slot");
        slot.revoked.get_or_insert(reason);
        slot.idle.take();
    }

    pub(crate) fn check(&self) -> Result<(), Refusal> {
        self.complete(|| ())
    }

    /// Linearize the terminal audit commit against a concurrent revocation.
    /// The callback does no IPC and never tries to take the launch lock.
    pub(super) fn complete<T>(&self, commit: impl FnOnce() -> T) -> Result<T, Refusal> {
        let slot = self.0.slot.lock().expect("owner slot");
        match slot.revoked {
            Some(reason) => Err(reason),
            None => Ok(commit()),
        }
    }

    pub(super) fn submit(
        &self,
        settings: protocol::Settings,
        operation: protocol::Operation,
        cancel: Shutdown,
    ) -> Result<Pending, Refusal> {
        if !self.0.armed {
            return Err(Refusal::DispatchUnverified);
        }
        if !operation.valid() {
            return Err(Refusal::Protocol);
        }
        if cancel.is_cancelled() {
            return Err(Refusal::Cancelled);
        }
        let (reply, result) = oneshot::channel();
        {
            let mut slot = self.0.slot.lock().expect("owner slot");
            if let Some(reason) = slot.revoked {
                return Err(reason);
            }
            let send = slot.idle.take().ok_or(Refusal::Busy)?;
            send.send(Call {
                settings,
                operation,
                reply,
                cancel,
            })
            .map_err(|_| Refusal::WorkerExited)?;
        }
        Ok(Pending(result))
    }

    #[cfg(test)]
    pub(crate) async fn execute(
        &self,
        settings: protocol::Settings,
        operation: protocol::Operation,
        cancel: Shutdown,
    ) -> Reply {
        self.submit(settings, operation, cancel)?.result(self).await
    }
}

pub(super) async fn exchange(
    pipe: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    seq: u64,
    settings: protocol::Settings,
    operation: protocol::Operation,
) -> Reply {
    let deadline = operation.deadline();
    let request = ToWorker::Execute {
        seq,
        settings,
        operation,
    };
    tokio::time::timeout(deadline, async {
        super::write_bounded(pipe, &request, protocol::REQUEST_FRAME)
            .await
            .map_err(|_| Refusal::WorkerExited)?;
        let response = super::read_bounded::<ToService>(pipe, protocol::REPLY_FRAME)
            .await
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::InvalidData => Refusal::Protocol,
                _ => Refusal::WorkerExited,
            })?;
        let ToService::Executed {
            seq: echoed,
            result,
        } = response
        else {
            return Err(Refusal::Protocol);
        };
        if echoed != seq {
            return Err(Refusal::Protocol);
        }
        if let (Ok(output), ToWorker::Execute { operation, .. }) = (&result, &request) {
            output.validate(operation)?;
        }
        Ok(result)
    })
    .await
    .unwrap_or(Err(Refusal::WorkerExited))
}
