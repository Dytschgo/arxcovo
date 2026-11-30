//! The idle broker offers a one-use rendezvous for its verified launch.
//! Revoking the launch closes the rendezvous before process cleanup.
use super::{Refusal, ToService, ToWorker, WorkerState, protocol};
use crate::service::Shutdown;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use tokio::{
    io::AsyncWriteExt,
    sync::{oneshot, watch},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Default)]
pub(super) struct Cancellation {
    pub(super) request: CancellationToken,
    pub(super) dropped: Shutdown,
}

impl Cancellation {
    pub(super) fn is_cancelled(&self) -> bool {
        self.dropped.is_cancelled() || self.request.is_cancelled()
    }

    pub(super) async fn cancelled(&self) {
        tokio::select! {
            () = self.request.cancelled() => {}
            () = self.dropped.cancelled() => {}
        }
    }
}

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
    #[cfg(test)]
    before_commit: Option<Box<dyn FnOnce() + Send>>,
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

pub(super) struct Pending {
    reply: oneshot::Receiver<Reply>,
    dispatched: Arc<AtomicBool>,
}
impl Pending {
    pub(super) async fn result(&mut self, lease: &Lease) -> Reply {
        let result = (&mut self.reply).await;
        lease.check()?;
        result.unwrap_or(Err(Refusal::WorkerExited))
    }
    /// Whether the broker began writing this request to the worker. A request
    /// that may have reached the worker is audited as dispatched, never as
    /// refused, whatever revokes it afterwards.
    pub(super) fn dispatched(&self) -> bool {
        self.dispatched.load(Ordering::SeqCst)
    }
}

pub(super) struct Call {
    pub(super) settings: protocol::Settings,
    pub(super) operation: protocol::Operation,
    pub(super) reply: oneshot::Sender<Reply>,
    pub(super) cancel: Cancellation,
    pub(super) dispatched: Arc<AtomicBool>,
}

impl Lease {
    pub(super) fn revoke(&self, reason: Refusal) {
        let mut slot = self.0.slot.lock().expect("owner slot");
        slot.revoked.get_or_insert(reason);
        slot.idle.take();
    }

    /// The lease's revocation state under its slot lock. A terminal success
    /// is decided here: a revocation recorded before this sample refuses the
    /// result, and one recorded after it is ordered after a result the worker
    /// already returned and the broker already validated. The audit commit
    /// that follows runs off this lock, so revocation never waits on `SQLite`.
    pub(crate) fn check(&self) -> Result<(), Refusal> {
        match self.0.slot.lock().expect("owner slot").revoked {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }

    pub(super) fn submit(
        &self,
        settings: protocol::Settings,
        operation: protocol::Operation,
        cancel: Cancellation,
    ) -> Result<Pending, Refusal> {
        if cancel.is_cancelled() {
            return Err(Refusal::Cancelled);
        }
        if !self.0.armed {
            return Err(Refusal::DispatchUnverified);
        }
        if !operation.valid() {
            return Err(Refusal::Protocol);
        }
        let (reply, result) = oneshot::channel();
        let dispatched = Arc::new(AtomicBool::new(false));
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
                dispatched: dispatched.clone(),
            })
            .map_err(|_| Refusal::WorkerExited)?;
        }
        Ok(Pending {
            reply: result,
            dispatched,
        })
    }

    /// The send decision linearizes at the request-token sample. Keep the
    /// lease, supervisor stop and drop-cancellation state stable through that
    /// sample and publication of the dispatch bit. No lock spans I/O.
    pub(super) fn commit_to_send(
        &self,
        cancel: &Cancellation,
        stop: &Shutdown,
        dispatched: &AtomicBool,
    ) -> Result<(), Refusal> {
        let slot = self.0.slot.lock().expect("owner slot");
        #[cfg(test)]
        let slot = {
            let mut slot = slot;
            if let Some(hook) = slot.before_commit.take() {
                hook();
            }
            slot
        };
        let stopping = stop.cancel_state();
        let dropped = cancel.dropped.cancel_state();
        if *dropped || cancel.request.is_cancelled() {
            return Err(Refusal::Cancelled);
        }
        if let Some(reason) = slot.revoked {
            return Err(reason);
        }
        if *stopping {
            return Err(Refusal::OwnerSessionAbsent);
        }
        dispatched.store(true, Ordering::SeqCst);
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn before_commit(&self, hook: impl FnOnce() + Send + 'static) {
        self.0.slot.lock().expect("owner slot").before_commit = Some(Box::new(hook));
    }

    #[cfg(test)]
    pub(crate) async fn execute(
        &self,
        settings: protocol::Settings,
        operation: protocol::Operation,
        cancel: Shutdown,
    ) -> Reply {
        self.submit(
            settings,
            operation,
            Cancellation {
                dropped: cancel,
                ..Cancellation::default()
            },
        )?
        .result(self)
        .await
    }
}

pub(super) async fn exchange(
    pipe: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    seq: u64,
    settings: protocol::Settings,
    operation: protocol::Operation,
    commit: impl FnOnce() -> Result<(), Refusal>,
) -> Reply {
    let deadline = operation.deadline();
    let bound = operation.reply_bound();
    let request = ToWorker::Execute {
        seq,
        settings,
        operation,
    };
    tokio::time::timeout(deadline, async {
        let frame = super::encode_frame(&request, protocol::REQUEST_FRAME)
            .map_err(|_| Refusal::Protocol)?;
        commit()?;
        pipe.write_all(&frame)
            .await
            .map_err(|_| Refusal::WorkerExited)?;
        pipe.flush().await.map_err(|_| Refusal::WorkerExited)?;
        let response = super::read_bounded::<ToService>(pipe, bound)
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
