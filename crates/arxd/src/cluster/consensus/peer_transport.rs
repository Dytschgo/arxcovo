//! Private one-exchange Append transport. No factory, engine or service startup wiring.
use super::{
    Arx, Id, SmAdapter,
    learner_admission::{self, Controller, Reply as AdmissionReply},
    peer_control_wire as control, peer_registry, peer_rpc_wire as peer_wire,
};
use crate::cluster::{
    c13_diagnostics::record,
    enrollment::{ClusterId, NodeId},
    pki::verify::{self, AuthenticatedPeer, PeerVerifier, Registry},
};
use openraft::{
    errors::{RPCError, Unreachable},
    raft::{AppendEntriesRequest, AppendResult},
};
use rustls::{
    ClientConfig, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    time_provider::TimeProvider,
};
use std::{
    future::{Future, poll_fn},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU8, Ordering as AtomicOrdering},
    },
    task::{Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch},
    task::{JoinError, JoinHandle, JoinSet},
    time::{Instant, timeout_at},
};
use tokio_rustls::TlsConnector;

mod exchange;
#[cfg(any(test, target_os = "linux"))]
mod issuer_channel;

use exchange::inbound;
#[cfg(test)]
use exchange::{Reply, Request, outbound};
#[cfg(test)]
use std::cmp::Ordering;

const CONNECTIONS: usize = 32;
const HANDSHAKES: usize = 4;
const INBOUND_BUDGET: Duration = Duration::from_secs(5);
const CLOSE_BUDGET: Duration = Duration::from_secs(5);
const SEND_BUFFER: usize = 65536;
#[cfg(any(test, target_os = "linux"))]
const ISSUER_EXPORTER_LABEL: &[u8] = b"EXPORTER-Arxcovo-voter-ca/sender-to-receiver/v1";

pub(super) type DispatchFuture =
    Pin<Box<dyn Future<Output = Result<AppendResult<Arx>, Refusal>> + Send>>;
/// Implementations must not retain store ownership outside the transport keeper.
pub(super) trait AppendDispatch: Send + Sync {
    fn append(&self, request: AppendEntriesRequest<Arx>) -> DispatchFuture;
    fn ballot(&self, _request: openraft::raft::VoteRequest<Arx>, _pre: bool) -> BallotFuture {
        Box::pin(async { Err(Refusal::Dispatch) })
    }
    fn snapshot(
        &self,
        _vote: super::Vote<super::LeaderId>,
        _snapshot: openraft::Snapshot<super::LeaderId, super::Members, Vec<u8>>,
    ) -> SnapshotFuture {
        Box::pin(async { Err(Refusal::Dispatch) })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    Busy,
    Closed,
    NotReady,
    Address,
    Tls,
    Identity,
    Frame,
    Deadline,
    Dispatch,
    Unclean,
}

impl Refusal {
    fn diagnostic_category(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Closed => "closed",
            Self::NotReady => "unavailable",
            Self::Address => "address",
            Self::Tls => "tls",
            Self::Identity => "identity",
            Self::Deadline => "deadline",
            Self::Dispatch => "dispatch",
            Self::Frame | Self::Unclean => "transport",
        }
    }
}
impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Busy => "peer transport busy",
            Self::Closed => "peer transport closed",
            Self::NotReady => "peer transport not ready",
            Self::Address => "peer transport address refused",
            Self::Tls => "peer TLS refused",
            Self::Identity => "peer identity refused",
            Self::Frame => "peer frame refused",
            Self::Deadline => "peer deadline expired",
            Self::Dispatch => "peer dispatch unavailable",
            Self::Unclean => "peer transport close unclean",
        })
    }
}
impl std::error::Error for Refusal {}
pub(super) fn rpc_error(reason: Refusal) -> RPCError<Arx> {
    RPCError::Unreachable(Unreachable::new(&reason))
}
#[cfg(any(test, target_os = "linux"))]
fn activation_listener(
    address: SocketAddr,
    inherited: Option<std::net::TcpListener>,
) -> Result<TcpListener, Refusal> {
    let listener = match inherited {
        Some(listener) => {
            #[cfg(target_os = "linux")]
            crate::service::cluster_runtime::listen_inherited(&listener)
                .map_err(|_| Refusal::Address)?;
            listener
        }
        None => std::net::TcpListener::bind(address).map_err(|_| Refusal::Address)?,
    };
    if listener.local_addr().ok() != Some(address) {
        return Err(Refusal::Address);
    }
    listener
        .set_nonblocking(true)
        .map_err(|_| Refusal::Address)?;
    TcpListener::from_std(listener).map_err(|_| Refusal::Address)
}

pub(super) fn endpoint(text: &str) -> Result<SocketAddr, Refusal> {
    if text.len() > 200 {
        return Err(Refusal::Address);
    }
    let address: SocketAddr = text.parse().map_err(|_| Refusal::Address)?;
    let ip = address.ip();
    if address.port() == 0
        || address.to_string() != text
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_loopback()
        || matches!(ip, std::net::IpAddr::V4(a) if a.is_broadcast())
        || matches!(address, SocketAddr::V6(a) if a.scope_id() != 0 || a.ip().to_ipv4_mapped().is_some())
    {
        return Err(Refusal::Address);
    }
    Ok(address)
}
pub(super) struct Credentials {
    pub(super) root: CertificateDer<'static>,
    pub(super) leaf: CertificateDer<'static>,
    pub(super) key: PrivateKeyDer<'static>,
    pub(super) time: Arc<dyn TimeProvider>,
}
struct Resources {
    cluster: ClusterId,
    node: NodeId,
    registry: peer_registry::AppliedRegistry,
    credentials: Credentials,
    learner: Option<Arc<peer_registry::LearnerGate>>,
    server: Arc<ServerConfig>,
    dispatch: Arc<dyn AppendDispatch>,
}
impl Resources {
    // The owned outbound exchange checks applied authority before its first write.
    fn outbound_tls_config(&self, target: NodeId) -> Result<Arc<ClientConfig>, Refusal> {
        self.client_with_registry(target, Arc::new(|_, _, _| Ok(())))
    }

    // Raw TLS probes have no owned exchange to perform post-TLS authorization.
    #[cfg(test)]
    fn client_config(&self, target: NodeId) -> Result<Arc<ClientConfig>, Refusal> {
        self.client_with_registry(target, self.registry.immediate())
    }

    fn admission_client_config(&self, target: NodeId) -> Result<Arc<ClientConfig>, Refusal> {
        let gate = self.learner.as_ref().ok_or(Refusal::Identity)?.clone();
        self.client_with_registry(
            target,
            Arc::new(move |cluster, node, key| gate.authorize_admission_anchor(cluster, node, key)),
        )
    }

    fn client_with_registry(
        &self,
        target: NodeId,
        registry: Registry,
    ) -> Result<Arc<ClientConfig>, Refusal> {
        let verifier = PeerVerifier::new(self.credentials.root.clone(), self.cluster, registry)
            .map_err(|_| Refusal::Tls)?
            .client(target);
        verify::client_config(
            verifier,
            self.credentials.leaf.clone(),
            self.credentials.key.clone_key(),
            self.credentials.time.clone(),
        )
        .map(Arc::new)
        .map_err(|_| Refusal::Tls)
    }
}
#[derive(Default)]
struct CloseState {
    aborting: bool,
    unclean: bool,
    finished: bool,
}
struct State {
    pending: Option<Credentials>,
    attach_attempted: bool,
    closed: bool,
    resources: Option<Arc<Resources>>,
    admission: Option<Arc<Controller>>,
    #[cfg(any(test, target_os = "linux"))]
    voter_receiver: Option<Arc<dyn issuer_channel::Receiver>>,
    #[cfg(any(test, target_os = "linux"))]
    voter_transfers: [Option<(NodeId, Arc<issuer_channel::AttemptState>)>; 2],
    keeper: Option<SmAdapter>,
    tasks: JoinSet<()>,
    // <=32 task results plus the single accept-loop result during close.
    join_errors: Vec<JoinError>,
    accept: Option<JoinHandle<()>>,
    close_deadline: Option<Instant>,
    close: CloseState,
    releasing: bool,
}
struct Shared {
    cluster: ClusterId,
    node: NodeId,
    failed: std::sync::atomic::AtomicBool,
    state: Mutex<State>,
    connections: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    stop: watch::Sender<bool>,
    #[cfg(test)]
    hooks: TestHooks,
}
pub(super) struct TransportOwner {
    shared: Arc<Shared>,
}
#[cfg(target_os = "linux")]
pub(super) struct BuildPeer(Weak<Shared>);

#[cfg(target_os = "linux")]
fn build_lock<T>(lock: &Mutex<T>) -> Option<std::sync::MutexGuard<'_, T>> {
    // Rustls verification is synchronous. Bound contention without changing
    // the Raft verifier's asynchronous STORE_WAIT or transport deadlines.
    let end = std::time::Instant::now() + Duration::from_millis(4);
    loop {
        match lock.try_lock() {
            Ok(guard) if std::time::Instant::now() < end => return Some(guard),
            Err(std::sync::TryLockError::WouldBlock) if std::time::Instant::now() < end => {
                std::thread::sleep(Duration::from_micros(250));
            }
            _ => return None,
        }
    }
}

#[cfg(target_os = "linux")]
const BUILD_LEARNER_WAIT: Duration = Duration::from_millis(4);

#[cfg(target_os = "linux")]
fn build_learner_ready(
    mut observe: impl FnMut(Instant) -> Result<(), peer_registry::ObservationRefusal>,
    now: impl Fn() -> Instant,
    mut pause: impl FnMut(Duration),
) -> bool {
    let deadline = now() + BUILD_LEARNER_WAIT;
    while now() < deadline {
        match observe(deadline) {
            Ok(()) => return true,
            Err(peer_registry::ObservationRefusal::StoreBusy) => {
                pause(Duration::from_micros(250).min(deadline.saturating_duration_since(now())));
            }
            Err(_) => return false,
        }
    }
    false
}

#[cfg(target_os = "linux")]
impl BuildPeer {
    fn shared(&self) -> Option<Arc<Shared>> {
        let shared = self.0.upgrade()?;
        (!shared.failed.load(AtomicOrdering::Acquire)).then_some(shared)
    }

    pub(super) fn identity(&self) -> Option<(ClusterId, NodeId)> {
        let shared = self.shared()?;
        Some((shared.cluster, shared.node))
    }

    fn resources(&self) -> Option<Arc<Resources>> {
        let shared = self.shared()?;
        let state = build_lock(&shared.state)?;
        if state.closed {
            return None;
        }
        let resources = state.resources.clone()?;
        drop(state);
        if let Some(gate) = &resources.learner
            && !build_learner_ready(
                |deadline| gate.inspect_strict(Some(deadline), |_| ()),
                Instant::now,
                std::thread::sleep,
            )
        {
            return None;
        }
        Some(resources)
    }

    fn key(
        &self,
        cluster: ClusterId,
        node: NodeId,
    ) -> Option<crate::cluster::enrollment::KeyDigest> {
        let shared = self.shared()?;
        let state = build_lock(&shared.state)?;
        if state.closed || shared.cluster != cluster {
            return None;
        }
        let sm = state.keeper.clone()?;
        drop(state);
        let store = build_lock(&sm.0)?;
        crate::cluster::delegated_build::applied_binding(&store, cluster, node)
    }

    pub(super) fn binding(&self, cluster: ClusterId, node: NodeId) -> Option<[u8; 32]> {
        self.key(cluster, node).map(|key| *key.as_bytes())
    }

    fn verifier(&self) -> Registry {
        let weak = self.0.clone();
        Arc::new(move |cluster, node, key| {
            let current = BuildPeer(weak.clone()).key(cluster, node);
            if current == Some(key) {
                Ok(())
            } else {
                Err(verify::VerifyRefusal::NotMember)
            }
        })
    }

    pub(super) fn build_client(&self, target: NodeId) -> Option<Arc<ClientConfig>> {
        let resources = self.resources()?;
        self.key(resources.cluster, resources.node)?;
        let mut client = resources
            .client_with_registry(target, self.verifier())
            .ok()?;
        Arc::get_mut(&mut client)?.alpn_protocols = vec![b"arxcovo-build/1".to_vec()];
        Some(client)
    }

    pub(super) fn build_server(&self) -> Option<Arc<ServerConfig>> {
        let resources = self.resources()?;
        self.key(resources.cluster, resources.node)?;
        let creds = &resources.credentials;
        let verifier = PeerVerifier::new(creds.root.clone(), resources.cluster, self.verifier())
            .ok()?
            .server();
        let mut config = verify::server_config(
            verifier,
            creds.leaf.clone(),
            creds.key.clone_key(),
            creds.time.clone(),
        )
        .ok()?;
        config.alpn_protocols = vec![b"arxcovo-build/1".to_vec()];
        Some(Arc::new(config))
    }
}

#[cfg(target_os = "linux")]
impl TransportOwner {
    pub(super) fn build_peer(&self) -> BuildPeer {
        BuildPeer(Arc::downgrade(&self.shared))
    }
}

#[derive(Clone)]
pub(super) struct AppendClient {
    shared: Weak<Shared>,
    target: Option<NodeId>,
    address: Result<SocketAddr, Refusal>,
}
struct Admission {
    resources: Arc<Resources>,
    connection: OwnedSemaphorePermit,
    handshake: OwnedSemaphorePermit,
}
impl Shared {
    fn closed(&self) -> bool {
        self.state.lock().map_or(true, |state| state.closed)
    }
    fn reap(state: &mut State) {
        while let Some(result) = state.tasks.try_join_next() {
            if let Err(error) = result {
                state.close.unclean = true;
                state.join_errors.push(error);
            }
        }
    }
    /// The caller holds the same gate through registration of the admitted task.
    fn admission(&self, state: &mut State) -> Result<Admission, Refusal> {
        if state.closed {
            return Err(Refusal::Closed);
        }
        if self.failed.load(std::sync::atomic::Ordering::Acquire) {
            return Err(Refusal::Dispatch);
        }
        Self::reap(state);
        if state.tasks.len() >= CONNECTIONS {
            return Err(Refusal::Busy);
        }
        let resources = state.resources.clone().ok_or(Refusal::NotReady)?;
        let connection = self
            .connections
            .clone()
            .try_acquire_owned()
            .map_err(|_| Refusal::Busy)?;
        let handshake = self
            .handshakes
            .clone()
            .try_acquire_owned()
            .map_err(|_| Refusal::Busy)?;
        Ok(Admission {
            resources,
            connection,
            handshake,
        })
    }
}
impl TransportOwner {
    #[cfg(test)]
    pub(super) fn new(
        cluster: ClusterId,
        node: NodeId,
        sm: &SmAdapter,
        credentials: Credentials,
        dispatch: Arc<dyn AppendDispatch>,
    ) -> Result<Self, Refusal> {
        let resources = make_resources(cluster, node, sm, credentials, dispatch)?;
        let (stop, _) = watch::channel(false);
        Ok(Self {
            shared: Arc::new(Shared {
                cluster,
                node,
                failed: std::sync::atomic::AtomicBool::new(false),
                state: Mutex::new(State {
                    pending: None,
                    attach_attempted: true,
                    closed: false,
                    resources: Some(resources),
                    admission: None,
                    #[cfg(any(test, target_os = "linux"))]
                    voter_receiver: None,
                    #[cfg(any(test, target_os = "linux"))]
                    voter_transfers: [const { None }; 2],
                    keeper: Some(sm.clone()),
                    tasks: JoinSet::new(),
                    join_errors: Vec::new(),
                    accept: None,
                    close_deadline: None,
                    close: CloseState::default(),
                    releasing: false,
                }),
                connections: Arc::new(Semaphore::new(CONNECTIONS)),
                handshakes: Arc::new(Semaphore::new(HANDSHAKES)),
                stop,
                #[cfg(test)]
                hooks: TestHooks::default(),
            }),
        })
    }
    pub(super) fn client(&self, target: u64, address: &str) -> AppendClient {
        AppendClient {
            shared: Arc::downgrade(&self.shared),
            target: NodeId::new(target),
            address: endpoint(address),
        }
    }
    #[cfg(test)]
    pub(super) fn loopback_client(&self, target: u64, address: SocketAddr) -> AppendClient {
        AppendClient {
            shared: Arc::downgrade(&self.shared),
            target: NodeId::new(target),
            address: if address.ip().is_loopback() && address.port() != 0 {
                Ok(address)
            } else {
                Err(Refusal::Address)
            },
        }
    }
    pub(super) async fn listen(&mut self, address: &str) -> Result<(), Refusal> {
        if self.shared.closed() {
            return Err(Refusal::Closed);
        }
        let address = endpoint(address)?;
        let listener = TcpListener::bind(address)
            .await
            .map_err(|_| Refusal::Address)?;
        self.listen_on(listener)
    }
    pub(super) fn listen_on(&mut self, listener: TcpListener) -> Result<(), Refusal> {
        let mut state = self.shared.state.lock().map_err(|_| Refusal::Unclean)?;
        if state.closed {
            return Err(Refusal::Closed);
        }
        if state.resources.is_none() || state.accept.is_some() {
            return Err(Refusal::NotReady);
        }
        Self::register_listener(&self.shared, &mut state, listener);
        Ok(())
    }
    fn register_listener(shared: &Arc<Shared>, state: &mut State, listener: TcpListener) {
        let shared = shared.clone();
        let mut stop = shared.stop.subscribe();
        state.accept = Some(tokio::spawn(async move {
            loop {
                if *stop.borrow() {
                    return;
                }
                let incoming = tokio::select! {
                    biased;
                    _ = stop.changed() => return,
                    incoming = listener.accept() => incoming,
                };
                let Ok((socket, peer)) = incoming else {
                    return;
                };
                #[cfg(not(all(test, target_os = "linux")))]
                let _ = peer;
                let deadline = Instant::now() + INBOUND_BUDGET;
                #[cfg(all(test, target_os = "linux"))]
                let trace = shared.hooks.gated_inbound.get().and_then(Weak::upgrade);
                #[cfg(all(test, target_os = "linux"))]
                if let Some(trace) = &trace {
                    trace.inbound(peer, "accepted", None);
                }
                let Ok(mut state) = shared.state.lock() else {
                    return;
                };
                let admitted = shared.admission(&mut state);
                let join_errors = if state.closed {
                    Vec::new()
                } else {
                    std::mem::take(&mut state.join_errors)
                };
                #[cfg(all(test, target_os = "linux"))]
                if let Some(trace) = &trace {
                    trace.inbound(peer, "admission", trace_refusal(admitted.as_ref().err()));
                }
                let admission = match admitted {
                    Ok(admission) => admission,
                    Err(reason) => {
                        drop(state);
                        drop(join_errors);
                        #[cfg(all(test, target_os = "linux"))]
                        GatedCallTrace::server_event(
                            trace.as_deref().map(|trace| (trace, peer)),
                            Event::Refused(reason),
                        );
                        event(&shared, Event::Refused(reason));
                        continue;
                    }
                };
                let task_shared = shared.clone();
                state.tasks.spawn(async move {
                    let Admission {
                        resources,
                        connection: _connection,
                        handshake,
                    } = admission;
                    let result = timeout_at(
                        deadline,
                        inbound(
                            &task_shared,
                            resources,
                            socket,
                            handshake,
                            deadline,
                            #[cfg(all(test, target_os = "linux"))]
                            trace.as_deref().map(|trace| (trace, peer)),
                        ),
                    )
                    .await
                    .unwrap_or(Err(Refusal::Deadline));
                    #[cfg(all(test, target_os = "linux"))]
                    if let Some(trace) = &trace {
                        trace.inbound(peer, "finished", trace_refusal(result.as_ref().err()));
                        GatedCallTrace::server_event(
                            Some((trace, peer)),
                            Event::Finished(result.as_ref().err().copied()),
                        );
                    }
                    event(&task_shared, Event::Finished(result.err()));
                });
                drop(state);
                drop(join_errors);
            }
        }));
    }
    fn mark_aborting(state: &mut State) {
        state.close.unclean = true;
        state.close.aborting = true;
        if let Some(accept) = &state.accept {
            accept.abort();
        }
        state.tasks.abort_all();
    }

    fn poll_drain_tasks(state: &mut State, cx: &mut std::task::Context<'_>) -> Poll<()> {
        if let Some(accept) = &mut state.accept {
            let result = ready!(Pin::new(accept).poll(cx));
            if let Err(error) = result {
                state.close.unclean = true;
                state.join_errors.push(error);
            }
            state.accept.take();
        }
        while let Poll::Ready(Some(result)) = state.tasks.poll_join_next(cx) {
            if let Err(error) = result {
                state.close.unclean = true;
                state.join_errors.push(error);
            }
        }
        if state.tasks.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    /// All handles remain in State across every await and cancelled close future.
    pub(super) async fn close(&mut self) -> Result<(), Refusal> {
        let deadline = {
            let mut state = self.shared.state.lock().map_err(|_| Refusal::Unclean)?;
            if state.close.finished {
                return if state.close.unclean {
                    Err(Refusal::Unclean)
                } else {
                    Ok(())
                };
            }
            state.closed = true;
            if state.releasing {
                state.close.unclean = true;
            }
            let deadline = *state
                .close_deadline
                .get_or_insert_with(|| Instant::now() + CLOSE_BUDGET);
            if Instant::now() >= deadline || state.close.aborting {
                Self::mark_aborting(&mut state);
            }
            deadline
        };
        self.shared.stop.send_replace(true);
        let drained = timeout_at(
            deadline,
            poll_fn(|cx| {
                let Ok(mut state) = self.shared.state.lock() else {
                    return Poll::Ready(Err(Refusal::Unclean));
                };
                ready!(Self::poll_drain_tasks(&mut state, cx));
                Poll::Ready(Ok(()))
            }),
        )
        .await;
        if !matches!(drained, Ok(Ok(()))) || Instant::now() >= deadline {
            let mut state = self.shared.state.lock().map_err(|_| Refusal::Unclean)?;
            Self::mark_aborting(&mut state);
        }
        #[cfg(test)]
        {
            let aborting = self
                .shared
                .state
                .lock()
                .map_err(|_| Refusal::Unclean)?
                .close
                .aborting;
            if aborting {
                stage(&self.shared, Stage::CloseAborted).await;
            }
        }
        // Cancelling here also leaves each handle and keeper in persistent State.
        let (resources, keeper, pending, join_errors, unclean) = poll_fn(|cx| {
            let Ok(mut state) = self.shared.state.lock() else {
                return Poll::Ready(Err(Refusal::Unclean));
            };
            ready!(Self::poll_drain_tasks(&mut state, cx));
            // Move handles out, but never run dispatch/store destructors under the gate.
            state.releasing = true;
            let join_errors = std::mem::take(&mut state.join_errors);
            Poll::Ready(Ok((
                state.resources.take(),
                state.keeper.take(),
                state.pending.take(),
                join_errors,
                state.close.unclean,
            )))
        })
        .await?;
        // No await from extraction through release/completion: cancellation cannot
        // strand these references in a suspended close future. A destructor panic
        // leaves releasing=true, so a subsequent close cannot claim clean release.
        drop(join_errors);
        drop(resources);
        drop(keeper);
        drop(pending);
        let mut state = self.shared.state.lock().map_err(|_| Refusal::Unclean)?;
        state.releasing = false;
        state.close.finished = true;
        state.close.unclean |= unclean || Instant::now() >= deadline;
        if state.close.unclean {
            Err(Refusal::Unclean)
        } else {
            Ok(())
        }
    }
}
impl Drop for TransportOwner {
    fn drop(&mut self) {
        self.shared.stop.send_replace(true);
        if let Ok(mut state) = self.shared.state.lock() {
            state.closed = true;
            if !state.close.finished {
                state.close.unclean = true;
                if let Some(accept) = &state.accept {
                    accept.abort();
                }
                state.tasks.abort_all();
            }
        }
    }
}
fn before_dispatch(shared: &Shared, deadline: Instant) -> Result<(), Refusal> {
    if Instant::now() >= deadline {
        return Err(Refusal::Deadline);
    }
    if shared.failed.load(std::sync::atomic::Ordering::Acquire) {
        return Err(Refusal::Dispatch);
    }
    if shared.closed() {
        return Err(Refusal::Closed);
    }
    Ok(())
}
pub(super) async fn clean_end<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(), Refusal> {
    let mut extra = [0; 1];
    match stream.read(&mut extra).await {
        Ok(0) => Ok(()),
        _ => Err(Refusal::Frame),
    }
}
async fn send_frame<S: AsyncWrite + Unpin>(stream: &mut S, frame: &[u8]) -> Result<(), Refusal> {
    stream.write_all(frame).await.map_err(|_| Refusal::Frame)?;
    stream.flush().await.map_err(|_| Refusal::Frame)?;
    stream.shutdown().await.map_err(|_| Refusal::Frame)
}

// Hooks are observation/gates around actual I/O, never replacements for TLS or registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Stage {
    ServerHandshake,
    ServerAuthenticated,
    RequestRead,
    BeforeDispatch,
    BeforeReply,
    BeforeConnect,
    ClientHandshake,
    #[cfg(test)]
    BeforeClientAuthorization,
    ClientAuthenticated,
    ReplyRead,
    #[cfg(test)]
    CloseAborted,
    #[cfg(test)]
    SnapshotPartialBody,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Event {
    #[cfg(test)]
    LearnerDispatch(peer_registry::Lane),
    Stage(Stage),
    Refused(Refusal),
    Finished(Option<Refusal>),
}
fn event(shared: &Shared, event: Event) {
    #[cfg(test)]
    shared.hooks.emit(event);
    #[cfg(not(test))]
    let _ = (shared, event);
}
async fn stage(shared: &Shared, stage: Stage) {
    event(shared, Event::Stage(stage));
    #[cfg(test)]
    shared.hooks.wait(stage).await;
}
#[cfg(all(test, target_os = "linux"))]
pub(super) struct GatedCallerOutcome {
    pub(super) source: Option<SocketAddr>,
    pub(super) result: Result<(), Refusal>,
}

// Record only the selected caller. Accept may precede publication of its
// local endpoint, so keep a bounded buffer and match by endpoint at readout.
#[cfg(all(test, target_os = "linux"))]
#[derive(Default)]
pub(super) struct GatedCallTrace {
    entry: std::sync::OnceLock<Instant>,
    soft_ttl: std::sync::OnceLock<Duration>,
    source: std::sync::OnceLock<SocketAddr>,
    caller: Mutex<Vec<TimedStage>>,
    inbound: Mutex<Vec<(SocketAddr, TimedStage)>>,
    server_events: Mutex<GatedServerEvents>,
    server_changed: tokio::sync::Notify,
    // The selected caller enters its exchange only after the fixture releases it.
    released: std::sync::atomic::AtomicBool,
    release: tokio::sync::Notify,
    // Calls the Engine dropped while the fixture still held them, and the
    // entry count of the call that entered.
    reselected: std::sync::atomic::AtomicUsize,
    entries: std::sync::OnceLock<usize>,
}

#[cfg(all(test, target_os = "linux"))]
const GATED_EVENT_LIMIT: usize = 8 * CONNECTIONS;

#[cfg(all(test, target_os = "linux"))]
#[derive(Default)]
struct GatedServerEvents {
    candidates: Vec<(SocketAddr, Instant, Event)>,
    unrelated: Vec<(Duration, Event)>,
    candidates_overflowed: bool,
    unrelated_omitted: usize,
}
#[cfg(all(test, target_os = "linux"))]
type TimedStage = (Duration, &'static str, Option<String>);

#[cfg(all(test, target_os = "linux"))]
impl GatedCallTrace {
    /// Let the selected caller enter its exchange. Its RPC deadline starts then.
    pub(super) fn release_caller(&self) {
        self.released.store(true, AtomicOrdering::Release);
        self.release.notify_waiters();
    }

    async fn caller_released(&self) {
        loop {
            let notified = self.release.notified();
            let mut notified = std::pin::pin!(notified);
            notified.as_mut().enable();
            if self.released.load(AtomicOrdering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    /// The selected caller's exchange entry, once it has entered.
    pub(super) fn entry(&self) -> Option<Instant> {
        self.entry.get().copied()
    }

    fn set_source(&self, source: SocketAddr) {
        let _ = self.source.set(source);
        self.server_changed.notify_one();
    }

    fn server_event(trace: Option<(&Self, SocketAddr)>, event: Event) {
        let Some((trace, peer)) = trace else { return };
        let Some(entry) = trace.entry.get() else {
            return;
        };
        let at = Instant::now();
        let mut events = trace.server_events.lock().unwrap();
        if trace.source.get().is_some_and(|source| *source != peer) {
            if events.unrelated.len() < GATED_EVENT_LIMIT {
                events.unrelated.push((at.duration_since(*entry), event));
            } else {
                events.unrelated_omitted = events.unrelated_omitted.saturating_add(1);
            }
            return;
        }
        if events.candidates.len() < GATED_EVENT_LIMIT {
            events.candidates.push((peer, at, event));
        } else {
            events.candidates_overflowed = true;
        }
        drop(events);
        trace.server_changed.notify_one();
    }

    // The accept task may report stages before the caller publishes its endpoint.
    // Keep those candidates until a single reader can correlate them.
    pub(super) async fn next_server_event(
        &self,
        cursor: &mut usize,
    ) -> Result<(SocketAddr, Instant, Event), &'static str> {
        loop {
            if let Some(source) = self.source.get() {
                let events = self.server_events.lock().unwrap();
                if events.candidates_overflowed {
                    return Err("gated transport observation overflowed");
                }
                for &(peer, at, event) in &events.candidates[*cursor..] {
                    *cursor += 1;
                    if peer == *source {
                        return Ok((peer, at, event));
                    }
                }
            }
            self.server_changed.notified().await;
        }
    }

    pub(super) fn caller(&self, stage: &'static str, error: Option<String>) {
        if let Some(entry) = self.entry.get() {
            let elapsed = entry.elapsed();
            let mut caller = self.caller.lock().unwrap();
            if caller.len() < GATED_EVENT_LIMIT {
                caller.push((elapsed, stage, error));
            }
        }
    }

    fn inbound(&self, peer: SocketAddr, stage: &'static str, error: Option<String>) {
        if let Some(entry) = self.entry.get()
            && self.source.get().is_none_or(|source| *source == peer)
        {
            let elapsed = entry.elapsed();
            let mut inbound = self.inbound.lock().unwrap();
            if inbound.len() < GATED_EVENT_LIMIT {
                inbound.push((peer, (elapsed, stage, error)));
            }
        }
    }

    // Endpoints are only correlation keys and never escape the trace.
    pub(super) fn summary(&self) -> impl std::fmt::Debug {
        let inbound = self
            .inbound
            .lock()
            .unwrap()
            .iter()
            .filter(|(peer, _)| Some(peer) == self.source.get())
            .map(|(_, stage)| stage.clone())
            .collect::<Vec<_>>();
        let events = self.server_events.lock().unwrap();
        let mut unrelated = Vec::new();
        if let (Some(source), Some(entry)) = (self.source.get(), self.entry.get()) {
            unrelated.extend(
                events
                    .candidates
                    .iter()
                    .filter(|(peer, _, _)| peer != source)
                    .map(|(_, at, event)| (at.duration_since(*entry), *event)),
            );
        }
        unrelated.extend_from_slice(&events.unrelated);
        (
            self.soft_ttl.get().copied(),
            (
                self.entries.get().copied(),
                self.reselected.load(AtomicOrdering::Relaxed),
            ),
            self.caller.lock().unwrap().clone(),
            inbound,
            unrelated,
            events.unrelated_omitted,
        )
    }
}

#[cfg(all(test, target_os = "linux"))]
fn trace_refusal(reason: Option<&Refusal>) -> Option<String> {
    reason.map(|reason| format!("{reason:?}"))
}

#[cfg(all(test, target_os = "linux"))]
fn handshake_error(error: &std::io::Error) -> String {
    use rustls::{CertificateError, Error};
    use verify::VerifyRefusal;

    match error
        .get_ref()
        .and_then(|error| error.downcast_ref::<Error>())
    {
        Some(Error::FailedToGetCurrentTime) => "TLS clock unavailable".into(),
        Some(Error::InvalidCertificate(
            CertificateError::Expired
            | CertificateError::ExpiredContext { .. }
            | CertificateError::NotValidYet
            | CertificateError::NotValidYetContext { .. },
        )) => "TLS certificate time".into(),
        Some(Error::InvalidCertificate(CertificateError::Other(other))) => {
            match other.0.downcast_ref::<VerifyRefusal>() {
                Some(reason) => format!("TLS peer verification {reason:?}"),
                None => "TLS certificate".into(),
            }
        }
        Some(Error::InvalidCertificate(_)) => "TLS certificate".into(),
        Some(Error::AlertReceived(alert)) => format!("TLS peer alert {alert:?}"),
        Some(_) => "TLS protocol".into(),
        None => format!("socket {:?}", error.kind()),
    }
}

#[cfg(all(test, target_os = "linux"))]
type GatedCaller = (
    NodeId,
    Arc<GatedCallTrace>,
    oneshot::Sender<GatedCallerOutcome>,
);

#[cfg(test)]
#[derive(Default)]
struct TestHooks {
    drop_issuer_ack: std::sync::atomic::AtomicBool,
    events: Mutex<Option<tokio::sync::mpsc::Sender<Event>>>,
    gates: Mutex<std::collections::BTreeMap<Stage, Arc<Semaphore>>>,
    #[cfg(all(test, target_os = "linux"))]
    gated_caller: Mutex<Option<GatedCaller>>,
    #[cfg(all(test, target_os = "linux"))]
    gated_inbound: std::sync::OnceLock<Weak<GatedCallTrace>>,
}
#[cfg(test)]
impl TestHooks {
    #[cfg(all(test, target_os = "linux"))]
    fn take_gated_caller(
        &self,
        target: Option<NodeId>,
    ) -> Option<(Arc<GatedCallTrace>, oneshot::Sender<GatedCallerOutcome>)> {
        let mut armed = self.gated_caller.lock().unwrap();
        if target != armed.as_ref().map(|(target, _, _)| *target) {
            return None;
        }
        armed.take().map(|(_, trace, sender)| (trace, sender))
    }

    // A selected call dropped before it entered its exchange never reached the
    // transport. The next call to the same target takes the selection.
    #[cfg(all(test, target_os = "linux"))]
    fn reselect_gated_caller(
        &self,
        target: NodeId,
        trace: Arc<GatedCallTrace>,
        sender: oneshot::Sender<GatedCallerOutcome>,
    ) {
        let mut armed = self.gated_caller.lock().unwrap();
        if armed.is_none() && trace.entry.get().is_none() {
            trace.reselected.fetch_add(1, AtomicOrdering::Relaxed);
            *armed = Some((target, trace, sender));
        }
    }

    fn emit(&self, event: Event) {
        if let Some(events) = self.events.lock().unwrap().as_ref() {
            let _ = events.try_send(event);
        }
    }
    async fn wait(&self, stage: Stage) {
        let gate = self.gates.lock().unwrap().get(&stage).cloned();
        if let Some(gate) = gate {
            let _ = gate.acquire().await;
        }
    }
}
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(super) use tests::admission_test_peer;
pub(super) type BallotFuture =
    Pin<Box<dyn Future<Output = Result<openraft::raft::VoteResponse<Arx>, Refusal>> + Send>>;
pub(super) type SnapshotFuture =
    Pin<Box<dyn Future<Output = Result<openraft::raft::SnapshotResponse<Arx>, Refusal>> + Send>>;
type Ballot = openraft::raft::VoteRequest<Arx>;
type BallotReply = openraft::raft::VoteResponse<Arx>;
type Snapshot = openraft::Snapshot<super::LeaderId, super::Members, Vec<u8>>;
type BallotVote = super::Vote<super::LeaderId>;

fn make_resources(
    cluster: ClusterId,
    node: NodeId,
    sm: &SmAdapter,
    credentials: Credentials,
    dispatch: Arc<dyn AppendDispatch>,
) -> Result<Arc<Resources>, Refusal> {
    make_resources_for_learner(cluster, node, sm, credentials, dispatch, None)
}

fn make_resources_for_learner(
    cluster: ClusterId,
    node: NodeId,
    sm: &SmAdapter,
    credentials: Credentials,
    dispatch: Arc<dyn AppendDispatch>,
    learner: Option<Arc<peer_registry::LearnerGate>>,
) -> Result<Arc<Resources>, Refusal> {
    let registry = peer_registry::AppliedRegistry::new(sm);
    // PeerVerifier still checks the chain and cluster identity. The owned
    // inbound exchange performs the store-dependent check before framing.
    let verifier = PeerVerifier::new(
        credentials.root.clone(),
        cluster,
        Arc::new(|_, _, _| Ok(())),
    )
    .map_err(|_| Refusal::Tls)?
    .server();
    let server = Arc::new(
        verify::server_config(
            verifier,
            credentials.leaf.clone(),
            credentials.key.clone_key(),
            credentials.time.clone(),
        )
        .map_err(|_| Refusal::Tls)?,
    );
    Ok(Arc::new(Resources {
        cluster,
        node,
        registry,
        credentials,
        learner,
        server,
        dispatch,
    }))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Health {
    Pending,
    Attaching,
    Ready,
    Closing,
    Closed,
    EngineUnavailable,
}
#[derive(Clone)]
pub(super) struct PeerFactory {
    shared: Weak<Shared>,
    #[cfg(test)]
    loopback: bool,
}
impl PeerFactory {
    pub(super) fn install_admission(&self, controller: Arc<Controller>) -> Result<(), Refusal> {
        let shared = self.shared.upgrade().ok_or(Refusal::Closed)?;
        let mut state = shared.state.lock().map_err(|_| Refusal::Closed)?;
        if state.closed
            || state.admission.is_some()
            || state.resources.as_ref().is_none_or(|r| r.learner.is_some())
        {
            return Err(Refusal::NotReady);
        }
        state.admission = Some(controller);
        Ok(())
    }

    fn client(&self, target: u64, node: &openraft::BasicNode) -> AppendClient {
        AppendClient {
            shared: self.shared.clone(),
            target: NodeId::new(target),
            address: {
                #[cfg(test)]
                if self.loopback {
                    return AppendClient {
                        shared: self.shared.clone(),
                        target: NodeId::new(target),
                        address: node
                            .addr
                            .parse::<SocketAddr>()
                            .map_err(|_| Refusal::Address)
                            .and_then(|a| {
                                if a.ip().is_loopback()
                                    && a.port() != 0
                                    && a.to_string() == node.addr
                                {
                                    Ok(a)
                                } else {
                                    Err(Refusal::Address)
                                }
                            }),
                    };
                }
                endpoint(&node.addr)
            },
        }
    }
}
impl openraft::network::RaftNetworkFactory<Arx> for PeerFactory {
    type Network = AppendClient;
    async fn new_client(&mut self, t: u64, n: &openraft::BasicNode) -> AppendClient {
        self.client(t, n)
    }
    async fn new_heartbeat_client(&mut self, t: u64, n: &openraft::BasicNode) -> AppendClient {
        self.client(t, n)
    }
    async fn new_snapshot_client(&mut self, t: u64, n: &openraft::BasicNode) -> AppendClient {
        self.client(t, n)
    }
}
impl TransportOwner {
    pub(super) fn pending(
        cluster: ClusterId,
        node: NodeId,
        credentials: Credentials,
    ) -> (Self, PeerFactory) {
        Self::pending_stage(cluster, node, Some(credentials))
    }
    #[cfg(any(test, target_os = "linux"))]
    pub(super) fn pending_founder(cluster: ClusterId, node: NodeId) -> (Self, PeerFactory) {
        Self::pending_stage(cluster, node, None)
    }
    fn pending_stage(
        cluster: ClusterId,
        node: NodeId,
        credentials: Option<Credentials>,
    ) -> (Self, PeerFactory) {
        let (stop, _) = watch::channel(false);
        let shared = Arc::new(Shared {
            cluster,
            node,
            failed: std::sync::atomic::AtomicBool::new(false),
            state: Mutex::new(State {
                pending: credentials,
                attach_attempted: false,
                closed: false,
                resources: None,
                admission: None,
                #[cfg(any(test, target_os = "linux"))]
                voter_receiver: None,
                #[cfg(any(test, target_os = "linux"))]
                voter_transfers: [const { None }; 2],
                keeper: None,
                tasks: JoinSet::new(),
                join_errors: Vec::new(),
                accept: None,
                close_deadline: None,
                close: CloseState::default(),
                releasing: false,
            }),
            connections: Arc::new(Semaphore::new(CONNECTIONS)),
            handshakes: Arc::new(Semaphore::new(HANDSHAKES)),
            stop,
            #[cfg(test)]
            hooks: TestHooks::default(),
        });
        let factory = PeerFactory {
            shared: Arc::downgrade(&shared),
            #[cfg(test)]
            loopback: false,
        };
        (Self { shared }, factory)
    }
    pub(super) fn health(&self) -> Health {
        if self
            .shared
            .failed
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Health::EngineUnavailable;
        }
        let Ok(s) = self.shared.state.lock() else {
            return Health::EngineUnavailable;
        };
        if s.close.finished {
            Health::Closed
        } else if s.closed {
            Health::Closing
        } else if s.resources.is_some() {
            Health::Ready
        } else if s.attach_attempted {
            Health::Attaching
        } else {
            Health::Pending
        }
    }
    pub(super) async fn attach(
        &mut self,
        sm: &SmAdapter,
        dispatch: Arc<dyn AppendDispatch>,
        address: &str,
    ) -> Result<(), Refusal> {
        let credentials = self.begin_attach()?;
        let resources = make_resources(
            self.shared.cluster,
            self.shared.node,
            sm,
            credentials,
            dispatch,
        )?;
        let listener = TcpListener::bind(endpoint(address)?)
            .await
            .map_err(|_| Refusal::Address)?;
        self.publish(sm, resources, listener)
    }
    fn begin_attach(&self) -> Result<Credentials, Refusal> {
        self.take_attach_credentials(None)
    }
    fn take_attach_credentials(&self, late: Option<Credentials>) -> Result<Credentials, Refusal> {
        let mut state = self.shared.state.lock().map_err(|_| Refusal::Unclean)?;
        if state.closed {
            return Err(Refusal::Closed);
        }
        if state.attach_attempted {
            return Err(Refusal::NotReady);
        }
        state.attach_attempted = true;
        match (state.pending.take(), late) {
            (Some(credentials), None) | (None, Some(credentials)) => Ok(credentials),
            _ => Err(Refusal::NotReady),
        }
    }
    #[cfg(test)]
    pub(super) fn attach_founder(
        &mut self,
        sm: &SmAdapter,
        dispatch: Arc<dyn AppendDispatch>,
        address: &str,
        credentials: Credentials,
    ) -> Result<(), Refusal> {
        self.attach_founder_on(sm, dispatch, address, credentials, None)
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(super) fn attach_founder_on(
        &mut self,
        sm: &SmAdapter,
        dispatch: Arc<dyn AppendDispatch>,
        address: &str,
        credentials: Credentials,
        inherited: Option<std::net::TcpListener>,
    ) -> Result<(), Refusal> {
        // The caller holds the job's close gate through bind and registration.
        // There is no await (and therefore no unowned listener) under that gate.
        let credentials = self.take_attach_credentials(Some(credentials))?;
        let resources = make_resources(
            self.shared.cluster,
            self.shared.node,
            sm,
            credentials,
            dispatch,
        )?;
        let listener = activation_listener(endpoint(address)?, inherited)?;
        self.publish(sm, resources, listener)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn founder_tls_probe(
        &self,
    ) -> Result<(Arc<ClientConfig>, impl Future<Output = bool> + use<>), Refusal> {
        let state = self.shared.state.lock().map_err(|_| Refusal::Unclean)?;
        let config = state
            .resources
            .as_ref()
            .ok_or(Refusal::NotReady)?
            .client_config(self.shared.node)?;
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        *self.shared.hooks.events.lock().unwrap() = Some(tx);
        Ok((config, async move {
            while let Some(event) = rx.recv().await {
                match event {
                    Event::Stage(Stage::ServerAuthenticated) => return true,
                    Event::Finished(_) | Event::Refused(_) => return false,
                    _ => {}
                }
            }
            false
        }))
    }
    fn publish(
        &mut self,
        sm: &SmAdapter,
        resources: Arc<Resources>,
        listener: TcpListener,
    ) -> Result<(), Refusal> {
        // Publish and register accept under the same gate; no task can be admitted between them.
        let mut state = self.shared.state.lock().map_err(|_| Refusal::Unclean)?;
        if state.closed {
            return Err(Refusal::Closed);
        }
        state.resources = Some(resources);
        state.keeper = Some(sm.clone());
        Self::register_listener(&self.shared, &mut state, listener);
        Ok(())
    }
    #[cfg(target_os = "linux")]
    pub(super) fn attach_learner(
        &mut self,
        sm: &SmAdapter,
        dispatch: Arc<dyn AppendDispatch>,
        address: SocketAddr,
        credentials: Credentials,
        gate: Arc<peer_registry::LearnerGate>,
        inherited: Option<std::net::TcpListener>,
    ) -> Result<(), Refusal> {
        let credentials = self.take_attach_credentials(Some(credentials))?;
        let resources = make_resources_for_learner(
            self.shared.cluster,
            self.shared.node,
            sm,
            credentials,
            dispatch,
            Some(gate),
        )?;
        let listener = activation_listener(endpoint(&address.to_string())?, inherited)?;
        self.publish(sm, resources, listener)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn factory_for_test(&self) -> PeerFactory {
        PeerFactory {
            shared: Arc::downgrade(&self.shared),
            loopback: false,
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn dispatch_observer(&self) -> tokio::sync::mpsc::Receiver<Event> {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        *self.shared.hooks.events.lock().unwrap() = Some(tx);
        rx
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn observe_gated_inbound(&self, trace: &Arc<GatedCallTrace>) {
        assert!(
            self.shared
                .hooks
                .gated_inbound
                .set(Arc::downgrade(trace))
                .is_ok()
        );
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn observe_gated_caller(
        &self,
        target: NodeId,
        trace: Arc<GatedCallTrace>,
    ) -> oneshot::Receiver<GatedCallerOutcome> {
        let (sender, receiver) = oneshot::channel();
        assert!(
            self.shared
                .hooks
                .gated_caller
                .lock()
                .unwrap()
                .replace((target, trace, sender))
                .is_none()
        );
        receiver
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn arm_before_dispatch(&self) {
        let gate = Arc::new(Semaphore::new(0));
        assert!(
            self.shared
                .hooks
                .gates
                .lock()
                .unwrap()
                .insert(Stage::BeforeDispatch, gate)
                .is_none()
        );
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn release_before_dispatch(&self) -> Option<Instant> {
        let mut gates = self.shared.hooks.gates.lock().unwrap();
        let gate = gates.remove(&Stage::BeforeDispatch)?;
        gate.add_permits(64);
        drop(gates);
        Some(Instant::now())
    }

    pub(super) fn joined(&self) -> bool {
        self.shared.state.lock().is_ok_and(|s| {
            s.close.finished
                && s.accept.is_none()
                && s.tasks.is_empty()
                && s.resources.is_none()
                && s.keeper.is_none()
        })
    }
}

#[cfg(test)]
impl TransportOwner {
    fn attach_reserved(
        &mut self,
        sm: &SmAdapter,
        dispatch: Arc<dyn AppendDispatch>,
        listener: TcpListener,
        expected: SocketAddr,
    ) -> Result<(), Refusal> {
        let credentials = self.begin_attach()?;
        if !expected.ip().is_loopback()
            || expected.port() == 0
            || listener.local_addr().map_err(|_| Refusal::Address)? != expected
        {
            return Err(Refusal::Address);
        }
        let snapshot = {
            let store = sm.0.try_lock().map_err(|_| Refusal::Identity)?;
            if let Some((_, m)) = store.membership() {
                let membership = super::decode(m).map_err(|_| Refusal::Identity)?;
                if membership
                    .get_node(&self.shared.node.get())
                    .is_none_or(|n| n.addr != expected.to_string())
                {
                    return Err(Refusal::Address);
                }
            }
            store.snapshot()
        };
        super::StateStore::inspect_snapshot(&snapshot, self.shared.cluster)
            .map_err(|_| Refusal::Identity)?;
        let resources = make_resources(
            self.shared.cluster,
            self.shared.node,
            sm,
            credentials,
            dispatch,
        )?;
        self.publish(sm, resources, listener)
    }
}

impl TransportOwner {
    pub(super) fn observe_failure(&self) {
        self.shared
            .failed
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

fn reverse(route: peer_wire::Route) -> peer_wire::Route {
    peer_wire::Route {
        cluster: route.cluster,
        source: route.target,
        target: route.source,
    }
}

pub(super) struct AdmissionClient {
    shared: Weak<Shared>,
    issuer: SocketAddr,
    advertised: SocketAddr,
}

impl TransportOwner {
    pub(super) fn admission_client(
        &self,
        issuer: SocketAddr,
        advertised: SocketAddr,
    ) -> Result<AdmissionClient, Refusal> {
        if endpoint(&issuer.to_string())? != issuer
            || endpoint(&advertised.to_string())? != advertised
            || !control::qualified(issuer)
            || !control::qualified(advertised)
        {
            return Err(Refusal::Address);
        }
        let state = self.shared.state.lock().map_err(|_| Refusal::Closed)?;
        if state.closed
            || state.accept.is_none()
            || state
                .resources
                .as_ref()
                .and_then(|r| r.learner.as_ref())
                .is_none()
        {
            return Err(Refusal::NotReady);
        }
        Ok(AdmissionClient {
            shared: Arc::downgrade(&self.shared),
            issuer,
            advertised,
        })
    }
}

// A response deadline and the writer compete to settle an unsent request.
// Once the write can start, I/O failure cannot establish non-delivery.
#[derive(Default)]
struct AdmissionWrite(AtomicU8);

impl AdmissionWrite {
    const UNSENT: u8 = 0;
    const WITHHELD: u8 = 1;
    const POSSIBLE: u8 = 2;

    fn begin(&self, shared: &Shared, deadline: Instant) -> Result<(), Refusal> {
        // Use the same gate as close through the transition to a possible write.
        let state = shared.state.lock().map_err(|_| Refusal::Closed)?;
        if state.closed || *shared.stop.borrow() {
            return Err(Refusal::Closed);
        }
        if shared.failed.load(AtomicOrdering::Acquire) {
            return Err(Refusal::Dispatch);
        }
        if Instant::now() >= deadline {
            return Err(Refusal::Deadline);
        }
        self.0
            .compare_exchange(
                Self::UNSENT,
                Self::POSSIBLE,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            )
            .map(|_| ())
            .map_err(|_| Refusal::Deadline)
    }

    fn unconfirmed(&self) -> AdmissionReply {
        match self.0.compare_exchange(
            Self::UNSENT,
            Self::WITHHELD,
            AtomicOrdering::AcqRel,
            AtomicOrdering::Acquire,
        ) {
            Err(Self::POSSIBLE) => AdmissionReply::Unknown,
            _ => AdmissionReply::Refused,
        }
    }
}

pub(super) struct AdmissionResponse {
    reply: oneshot::Receiver<Result<Result<AdmissionReply, Refusal>, tokio::time::error::Elapsed>>,
    deadline: Instant,
    write: Arc<AdmissionWrite>,
}

impl AdmissionResponse {
    pub(super) async fn reply(self) -> AdmissionReply {
        match timeout_at(self.deadline, self.reply).await {
            Ok(Ok(Ok(Ok(reply)))) if Instant::now() < self.deadline => {
                if let Some(category) = reply.refusal_category() {
                    record("admission-reply", category);
                }
                reply
            }
            failure => {
                let reply = self.write.unconfirmed();
                let category = match failure {
                    Ok(Ok(Ok(Err(error)))) => error.diagnostic_category(),
                    Ok(Err(_)) => "transport",
                    _ => "deadline",
                };
                record("admission-exchange", category);
                reply
            }
        }
    }
}

// Admission boundary probes belong to one exchange. They use private
// channels so the existing stage and dispatch observers keep their sequence.
#[cfg(test)]
enum AdmissionWriteBoundary {
    BeforeWrite,
    AfterPrefix,
}

#[cfg(test)]
struct AdmissionWritePause {
    boundary: AdmissionWriteBoundary,
    reached: oneshot::Sender<()>,
    resume: oneshot::Receiver<()>,
}

#[cfg(test)]
impl AdmissionWritePause {
    async fn wait(self) {
        if self.reached.send(()).is_ok() {
            let _ = self.resume.await;
        }
    }
}

impl AdmissionClient {
    pub(super) fn request(&self) -> Option<AdmissionResponse> {
        self.exchange(
            self.advertised,
            #[cfg(test)]
            None,
        )
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn conflicting_address(&self, advertised: SocketAddr) -> Option<AdmissionResponse> {
        self.exchange(advertised, None)
    }

    fn exchange(
        &self,
        advertised: SocketAddr,
        #[cfg(test)] pause: Option<AdmissionWritePause>,
    ) -> Option<AdmissionResponse> {
        let deadline = Instant::now() + learner_admission::BUDGET;
        let shared = self.shared.upgrade()?;
        let (tx, rx) = oneshot::channel();
        let write = Arc::new(AdmissionWrite::default());
        let mut join_errors = Vec::new();
        {
            let mut state = shared.state.lock().ok()?;
            let admission = shared.admission(&mut state);
            if !state.closed {
                join_errors.append(&mut state.join_errors);
            }
            let admission = admission.ok()?;
            let shared = shared.clone();
            let issuer = self.issuer;
            let write = write.clone();
            state.tasks.spawn(async move {
                let reply = timeout_at(
                    deadline,
                    outbound_admission(
                        &shared,
                        admission,
                        issuer,
                        advertised,
                        deadline,
                        &write,
                        #[cfg(test)]
                        pause,
                    ),
                )
                .await;
                let _ = tx.send(reply);
            });
        }
        drop(join_errors);
        Some(AdmissionResponse {
            reply: rx,
            deadline,
            write,
        })
    }
}

async fn outbound_admission(
    shared: &Shared,
    admission: Admission,
    issuer: SocketAddr,
    advertised: SocketAddr,
    deadline: Instant,
    write: &AdmissionWrite,
    #[cfg(test)] pause: Option<AdmissionWritePause>,
) -> Result<AdmissionReply, Refusal> {
    let Admission {
        resources,
        connection: _connection,
        handshake,
    } = admission;
    before_dispatch(shared, deadline)?;
    let gate = resources.learner.as_ref().ok_or(Refusal::Identity)?.clone();
    let target = gate.admission_anchor().map_err(|_| Refusal::Identity)?.0;
    let config = resources.admission_client_config(target)?;
    let socket = TcpStream::connect(issuer).await.map_err(|_| Refusal::Tls)?;
    let mut stream = TlsConnector::from(config)
        .connect_with(
            ServerName::try_from(verify::SERVER_NAME).map_err(|_| Refusal::Tls)?,
            socket,
            |c| c.set_buffer_limit(Some(SEND_BUFFER)),
        )
        .await
        .map_err(|_| Refusal::Tls)?;
    let peer = AuthenticatedPeer::from_client(stream.get_ref().1)
        .and_then(AuthenticatedPeer::authenticated_identity)
        .map_err(|_| Refusal::Identity)?;
    drop(handshake);
    let route = peer_wire::Route {
        cluster: resources.cluster,
        source: resources.node.get(),
        target: target.get(),
    };
    gate.authorize_admission_anchor(peer.0, peer.1, peer.2)
        .map_err(|_| Refusal::Identity)?;
    let frame = control::request(route, advertised);
    let frame = frame.as_slice();
    #[cfg(test)]
    let pause = match pause {
        Some(
            pause @ AdmissionWritePause {
                boundary: AdmissionWriteBoundary::BeforeWrite,
                ..
            },
        ) => {
            pause.wait().await;
            None
        }
        pause => pause,
    };
    write.begin(shared, deadline)?;
    #[cfg(test)]
    let frame = if let Some(pause) = pause {
        stream
            .write_all(&frame[..1])
            .await
            .map_err(|_| Refusal::Frame)?;
        stream.flush().await.map_err(|_| Refusal::Frame)?;
        pause.wait().await;
        before_dispatch(shared, deadline)?;
        &frame[1..]
    } else {
        frame
    };
    send_frame(&mut stream, frame).await?;
    let reply = control::read_reply(&mut stream, reverse(route), advertised).await?;
    clean_end(&mut stream).await?;
    gate.authorize_admission_anchor(peer.0, peer.1, peer.2)
        .map_err(|_| Refusal::Identity)?;
    before_dispatch(shared, deadline)?;
    Ok(reply)
}

#[cfg(any(test, target_os = "linux"))]
pub(super) use issuer_channel::Outcome as TransferOutcome;

#[cfg(all(test, target_os = "linux"))]
mod build_learner_readiness_tests {
    use super::*;
    use std::cell::Cell;

    // Hold a real mutex for the busy sample. Advance a controlled monotonic
    // clock during each pause so the 4 ms result is independent of scheduling.
    fn contended_readiness(release_after: Duration) -> (bool, Duration, usize) {
        let state = Mutex::new(());
        let mut held = Some(state.lock().unwrap());
        let start = Instant::now();
        let elapsed = Cell::new(Duration::ZERO);
        let mut samples = 0;
        let ready = build_learner_ready(
            |deadline| {
                assert_eq!(deadline, start + Duration::from_millis(4));
                samples += 1;
                match state.try_lock() {
                    Ok(_) => Ok(()),
                    Err(std::sync::TryLockError::WouldBlock) => {
                        Err(peer_registry::ObservationRefusal::StoreBusy)
                    }
                    Err(std::sync::TryLockError::Poisoned(_)) => panic!("fixture poisoned"),
                }
            },
            || start + elapsed.get(),
            |duration| {
                elapsed.set(elapsed.get() + duration);
                if elapsed.get() >= release_after {
                    drop(held.take());
                }
            },
        );
        (ready, elapsed.get(), samples)
    }

    #[test]
    fn readiness_recovers_when_contention_clears_inside_budget() {
        let release_after = Duration::from_millis(1);
        let (ready, elapsed, samples) = contended_readiness(release_after);
        assert!(ready);
        assert_eq!(elapsed, release_after);
        assert!(samples > 1);
    }

    #[test]
    fn readiness_refuses_if_contention_persists_at_deadline() {
        let (ready, elapsed, samples) = contended_readiness(Duration::MAX);
        assert!(!ready);
        assert_eq!(elapsed, Duration::from_millis(4));
        assert!(samples > 1);
    }
}
