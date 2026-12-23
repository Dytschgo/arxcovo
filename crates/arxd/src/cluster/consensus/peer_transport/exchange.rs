//! Inbound and outbound `OpenRaft` exchanges over the peer transport.

#[cfg(test)]
use super::AdmissionReply;
#[cfg(any(test, target_os = "linux"))]
use super::issuer_channel;
use super::{
    Admission, AppendClient, Arx, Ballot, BallotReply, BallotVote, Event, Id, NodeId, Refusal,
    Resources, SEND_BUFFER, Shared, Snapshot, Stage, before_dispatch, clean_end, control, event,
    peer_wire, reverse, rpc_error, send_frame, stage,
};
#[cfg(all(test, target_os = "linux"))]
use super::{GatedCallTrace, GatedCallerOutcome, handshake_error, peer_registry, trace_refusal};
use crate::cluster::pki::verify::{self, AuthenticatedPeer};
use openraft::{
    errors::{RPCError, Unreachable},
    network::RPCOption,
    raft::{AppendEntriesRequest, AppendError, AppendResult},
};
use rustls::pki_types::ServerName;
use std::{
    cmp::Ordering,
    future::{Future, poll_fn},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::Poll,
};
#[cfg(test)]
use tokio::io::AsyncWriteExt;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::TcpStream,
    sync::{OwnedSemaphorePermit, oneshot},
    time::{Instant, timeout_at},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn request_shape(request: &AppendEntriesRequest<Arx>, source: NodeId) -> Result<(), Refusal> {
    if request.entries.len() > crate::cluster::log_store::MAX_APPEND
        || !request.vote.committed
        || request.vote.leader_id.node_id != source.get()
    {
        return Err(Refusal::Frame);
    }
    let mut previous = request.prev_log_id;
    for entry in &request.entries {
        let index = previous
            .map_or(Some(0), |id| id.index.checked_add(1))
            .ok_or(Refusal::Frame)?;
        if entry.log_id.index != index || previous.is_some_and(|p| entry.log_id <= p) {
            return Err(Refusal::Frame);
        }
        previous = Some(entry.log_id);
    }
    Ok(())
}
fn reply_shape(
    sent_last: Option<Id>,
    sent_prev: Option<Id>,
    sent_vote: openraft::Vote<super::super::LeaderId>,
    reply: &AppendResult<Arx>,
) -> Result<(), Refusal> {
    let valid = match reply {
        Ok(accepted) => *accepted == sent_last,
        Err(AppendError::Conflict { log_id, .. }) => Some(*log_id) == sent_prev,
        Err(AppendError::HigherVote(vote)) => {
            vote.partial_cmp(&sent_vote) == Some(Ordering::Greater)
        }
    };
    if valid { Ok(()) } else { Err(Refusal::Frame) }
}
async fn read_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    expected: peer_wire::Route,
    kind: Option<peer_wire::Kind>,
) -> Result<Vec<u8>, Refusal> {
    let mut fixed = [0; peer_wire::HEADER_LEN];
    stream
        .read_exact(&mut fixed)
        .await
        .map_err(|_| Refusal::Frame)?;
    let header = peer_wire::inspect_header(&fixed).map_err(|_| Refusal::Frame)?;
    if kind.map_or_else(|| header.kind.reply().is_err(), |kind| header.kind != kind)
        || header.route != expected
    {
        return Err(Refusal::Frame);
    }
    let total = fixed
        .len()
        .checked_add(header.payload_len)
        .ok_or(Refusal::Frame)?;
    let mut frame = Vec::with_capacity(total);
    frame.extend(fixed);
    frame.resize(total, 0);
    stream
        .read_exact(&mut frame[fixed.len()..])
        .await
        .map_err(|_| Refusal::Frame)?;
    Ok(frame)
}

struct InboundControlPeer {
    authenticated: AuthenticatedPeer,
    peer: (
        crate::cluster::enrollment::ClusterId,
        NodeId,
        crate::cluster::enrollment::KeyDigest,
    ),
    route: peer_wire::Route,
    source: SocketAddr,
}

async fn handle_inbound_control(
    shared: &Shared,
    resources: &Resources,
    stream: &mut tokio_rustls::server::TlsStream<TcpStream>,
    ctx: InboundControlPeer,
    deadline: Instant,
) -> Result<(), Refusal> {
    let address = control::read_request(stream, ctx.route, ctx.source).await?;
    // Learner bootstrap has no control authority, even for the original anchor.
    if resources.learner.is_some() {
        return Err(Refusal::Identity);
    }
    resources
        .registry
        .authorize(
            ctx.peer.0,
            ctx.peer.1,
            ctx.peer.2,
            deadline,
            "admission-dispatch",
        )
        .await
        .map_err(|_| Refusal::Identity)?;
    before_dispatch(shared, deadline)?;
    let controller = shared
        .state
        .lock()
        .map_err(|_| Refusal::Closed)?
        .admission
        .clone()
        .ok_or(Refusal::NotReady)?;
    let reply = controller.admit(ctx.authenticated, address, deadline).await;
    #[cfg(test)]
    if matches!(reply, AdmissionReply::Applied(..))
        && controller
            .hooks
            .suppress_success
            .swap(false, std::sync::atomic::Ordering::AcqRel)
    {
        *controller.hooks.lost_reply.lock().unwrap() = Some(reply);
        return Ok(());
    }
    if Instant::now() >= deadline {
        return Err(Refusal::Deadline);
    }
    let frame = control::reply(reverse(ctx.route), reply);
    send_frame(stream, &frame).await
}

async fn authorize_inbound_dispatch(
    shared: &Shared,
    resources: &Resources,
    request: &Request,
    peer: (
        crate::cluster::enrollment::ClusterId,
        NodeId,
        crate::cluster::enrollment::KeyDigest,
    ),
    deadline: Instant,
    #[cfg(all(test, target_os = "linux"))] trace: Option<(&GatedCallTrace, SocketAddr)>,
) -> Result<(), Refusal> {
    if let Some(learner) = &resources.learner {
        if let Request::Append(append) = request
            && !learner.matches_original_append(append)
        {
            return Err(Refusal::Identity);
        }
        let bootstrap_allowed = matches!(request, Request::Append(_) | Request::Snapshot(..));
        let authorized = learner
            .authorize(peer.0, peer.1, peer.2, bootstrap_allowed, deadline)
            .await;
        #[cfg(all(test, target_os = "linux"))]
        if let Some((trace, peer)) = trace {
            trace.inbound(
                peer,
                "learner dispatch authorization",
                authorized
                    .as_ref()
                    .err()
                    .map(|reason| format!("{reason:?}")),
            );
        }
        let lane = authorized.map_err(|_| Refusal::Identity)?;
        before_dispatch(shared, deadline)?;
        #[cfg(all(test, target_os = "linux"))]
        GatedCallTrace::server_event(trace, Event::LearnerDispatch(lane));
        #[cfg(test)]
        event(shared, Event::LearnerDispatch(lane));
        #[cfg(not(test))]
        let _ = lane;
    } else {
        resources
            .registry
            .authorize(peer.0, peer.1, peer.2, deadline, "peer-dispatch")
            .await
            .map_err(|_| Refusal::Identity)?;
        before_dispatch(shared, deadline)?;
    }
    Ok(())
}

async fn accept_inbound_tls(
    shared: &Shared,
    resources: &Resources,
    socket: TcpStream,
    handshake: OwnedSemaphorePermit,
    deadline: Instant,
    #[cfg(all(test, target_os = "linux"))] trace: Option<(&GatedCallTrace, SocketAddr)>,
) -> Result<
    (
        tokio_rustls::server::TlsStream<TcpStream>,
        AuthenticatedPeer,
        (
            crate::cluster::enrollment::ClusterId,
            NodeId,
            crate::cluster::enrollment::KeyDigest,
        ),
    ),
    Refusal,
> {
    #[cfg(all(test, target_os = "linux"))]
    GatedCallTrace::server_event(trace, Event::Stage(Stage::ServerHandshake));
    stage(shared, Stage::ServerHandshake).await;
    before_dispatch(shared, deadline)?;
    #[cfg(all(test, target_os = "linux"))]
    if let Some((trace, peer)) = trace {
        trace.inbound(peer, "handshake start", None);
    }
    let stream = TlsAcceptor::from(resources.server.clone())
        .accept_with(socket, |c| c.set_buffer_limit(Some(SEND_BUFFER)))
        .await;
    #[cfg(all(test, target_os = "linux"))]
    if let Some((trace, peer)) = trace {
        trace.inbound(
            peer,
            "TLS client handshake",
            stream.as_ref().err().map(handshake_error),
        );
    }
    let stream = stream.map_err(|_| Refusal::Tls)?;
    let authenticated =
        AuthenticatedPeer::from_server(stream.get_ref().1).map_err(|_| Refusal::Identity)?;
    let peer = authenticated
        .authenticated_identity()
        .map_err(|_| Refusal::Identity)?;
    // TLS proved the certificate and key. Check local authority before
    // reading any application data, regardless of the peer's lane.
    let authorized = match &resources.learner {
        Some(learner) => learner
            .authorize(peer.0, peer.1, peer.2, true, deadline)
            .await
            .map(|_| ()),
        None => {
            resources
                .registry
                .authorize(peer.0, peer.1, peer.2, deadline, "peer-pre-frame")
                .await
        }
    };
    #[cfg(all(test, target_os = "linux"))]
    if let Some((trace, peer)) = trace {
        trace.inbound(
            peer,
            "inbound applied pre-frame authorization",
            authorized
                .as_ref()
                .err()
                .map(|reason| format!("{reason:?}")),
        );
    }
    authorized.map_err(|_| Refusal::Tls)?;
    drop(handshake);
    #[cfg(all(test, target_os = "linux"))]
    GatedCallTrace::server_event(trace, Event::Stage(Stage::ServerAuthenticated));
    stage(shared, Stage::ServerAuthenticated).await;
    before_dispatch(shared, deadline)?;
    if peer.0 != resources.cluster {
        return Err(Refusal::Identity);
    }
    Ok((stream, authenticated, peer))
}

async fn dispatch_and_send_inbound_reply(
    shared: &Shared,
    resources: &Resources,
    stream: &mut tokio_rustls::server::TlsStream<TcpStream>,
    request: Request,
    route: peer_wire::Route,
    deadline: Instant,
    #[cfg(all(test, target_os = "linux"))] trace: Option<(&GatedCallTrace, SocketAddr)>,
) -> Result<(), Refusal> {
    let expected = request.expected();
    #[cfg(all(test, target_os = "linux"))]
    if let Some((trace, peer)) = trace {
        trace.inbound(peer, "dispatch start", None);
    }
    let reply = match request {
        Request::Append(r) => resources.dispatch.append(r).await.map(Reply::Append),
        Request::Ballot(r, pre) => resources
            .dispatch
            .ballot(r, pre)
            .await
            .map(|r| Reply::Ballot(r, pre)),
        Request::Snapshot(v, s) => resources.dispatch.snapshot(v, s).await.map(Reply::Snapshot),
    };
    #[cfg(all(test, target_os = "linux"))]
    if let Some((trace, peer)) = trace {
        trace.inbound(
            peer,
            "dispatch returned",
            trace_refusal(reply.as_ref().err()),
        );
    }
    if matches!(reply, Err(Refusal::Dispatch)) {
        shared
            .failed
            .store(true, std::sync::atomic::Ordering::Release);
    }
    let reply = reply?;
    expected.check(&reply)?;
    let frame = reply.encode(peer_wire::Route {
        cluster: route.cluster,
        source: route.target,
        target: route.source,
    })?;
    #[cfg(all(test, target_os = "linux"))]
    GatedCallTrace::server_event(trace, Event::Stage(Stage::BeforeReply));
    stage(shared, Stage::BeforeReply).await;
    if Instant::now() >= deadline {
        return Err(Refusal::Deadline);
    }
    #[cfg(all(test, target_os = "linux"))]
    if let Some((trace, peer)) = trace {
        trace.inbound(peer, "reply send start", None);
        let sent = send_frame(stream, &frame).await;
        trace.inbound(
            peer,
            "reply send returned",
            trace_refusal(sent.as_ref().err()),
        );
        return sent;
    }
    send_frame(stream, &frame).await
}

pub(super) async fn inbound(
    shared: &Shared,
    resources: Arc<Resources>,
    socket: TcpStream,
    handshake: OwnedSemaphorePermit,
    deadline: Instant,
    #[cfg(all(test, target_os = "linux"))] trace: Option<(&GatedCallTrace, SocketAddr)>,
) -> Result<(), Refusal> {
    let source = socket.peer_addr();
    let (mut stream, authenticated, peer) = accept_inbound_tls(
        shared,
        &resources,
        socket,
        handshake,
        deadline,
        #[cfg(all(test, target_os = "linux"))]
        trace,
    )
    .await?;
    let route = peer_wire::Route {
        cluster: resources.cluster,
        source: peer.1.get(),
        target: resources.node.get(),
    };
    let mut magic = [0; 4];
    stream
        .read_exact(&mut magic)
        .await
        .map_err(|_| Refusal::Frame)?;
    #[cfg(any(test, target_os = "linux"))]
    if magic == control::issuer::MAGIC {
        return issuer_channel::receive(
            shared,
            &resources,
            stream,
            authenticated,
            source.map_err(|_| Refusal::Address)?,
            deadline,
        )
        .await;
    }
    if magic == control::MAGIC {
        let source = source.map_err(|_| Refusal::Address)?;
        return handle_inbound_control(
            shared,
            &resources,
            &mut stream,
            InboundControlPeer {
                authenticated,
                peer,
                route,
                source,
            },
            deadline,
        )
        .await;
    }
    let frame = read_frame(&mut magic.as_slice().chain(&mut stream), route, None).await?;
    #[cfg(all(test, target_os = "linux"))]
    GatedCallTrace::server_event(trace, Event::Stage(Stage::RequestRead));
    stage(shared, Stage::RequestRead).await;
    before_dispatch(shared, deadline)?;
    clean_end(&mut stream).await?;
    let request = Request::decode(&frame)?;
    request.shape(resources.cluster, peer.1)?;
    #[cfg(all(test, target_os = "linux"))]
    if let Some((trace, peer)) = trace {
        trace.inbound(peer, "before dispatch", None);
    }
    #[cfg(all(test, target_os = "linux"))]
    GatedCallTrace::server_event(trace, Event::Stage(Stage::BeforeDispatch));
    stage(shared, Stage::BeforeDispatch).await;
    before_dispatch(shared, deadline)?;
    authorize_inbound_dispatch(
        shared,
        &resources,
        &request,
        peer,
        deadline,
        #[cfg(all(test, target_os = "linux"))]
        trace,
    )
    .await?;
    dispatch_and_send_inbound_reply(
        shared,
        &resources,
        &mut stream,
        request,
        route,
        deadline,
        #[cfg(all(test, target_os = "linux"))]
        trace,
    )
    .await
}
impl AppendClient {
    async fn exchange(
        &mut self,
        request: Request,
        option: RPCOption,
        mut cancel: Pin<Box<dyn Future<Output = openraft::errors::ReplicationClosed> + Send>>,
        #[cfg(all(test, target_os = "linux"))] trace: Option<Arc<GatedCallTrace>>,
    ) -> Result<Reply, ExchangeError> {
        let entry = Instant::now();
        #[cfg(all(test, target_os = "linux"))]
        if let Some(trace) = &trace {
            let _ = trace.entry.set(entry);
        }
        if let Some(reason) = poll_fn(|cx| {
            Poll::Ready(match cancel.as_mut().poll(cx) {
                Poll::Ready(r) => Some(r),
                Poll::Pending => None,
            })
        })
        .await
        {
            return Err(ExchangeError::Cancelled(reason));
        }
        // The pinned soft_ttl implementation multiplies before dividing. Refuse
        // overflow rather than allowing an adversarial duration to panic.
        option
            .hard_ttl()
            .checked_mul(3)
            .ok_or(ExchangeError::Refused(Refusal::Deadline))?;
        let ttl = option.soft_ttl();
        #[cfg(all(test, target_os = "linux"))]
        if let Some(trace) = &trace {
            let _ = trace.soft_ttl.set(ttl);
        }
        let deadline = entry
            .checked_add(ttl)
            .filter(|_| !ttl.is_zero())
            .ok_or(ExchangeError::Refused(Refusal::Deadline))?;
        let shared = self
            .shared
            .upgrade()
            .ok_or(ExchangeError::Refused(Refusal::Closed))?;
        let address = self.address.map_err(ExchangeError::Refused)?;
        let target = self
            .target
            .ok_or(ExchangeError::Refused(Refusal::Address))?;
        let (tx, rx) = oneshot::channel();
        // Declared outside the lock scope so refusal unwinding unlocks first.
        let mut join_errors = Vec::new();
        {
            let mut state = shared
                .state
                .lock()
                .map_err(|_| ExchangeError::Refused(Refusal::Unclean))?;
            let admitted = shared.admission(&mut state);
            if !state.closed {
                join_errors.append(&mut state.join_errors);
            }
            let admission = admitted.map_err(ExchangeError::Refused)?;
            let shared = shared.clone();
            state.tasks.spawn(async move {
                let Admission {
                    resources,
                    connection: _connection,
                    handshake,
                } = admission;
                let result = tokio::select! { biased;
                    reason = &mut cancel => Err(ExchangeError::Cancelled(reason)),
                    result = timeout_at(
                    deadline,
                    outbound(
                        &shared, resources, address, target, request, handshake, deadline, &tx,
                        #[cfg(all(test, target_os = "linux"))]
                        trace.as_deref(),
                    ),
                ) => result.unwrap_or(Err(Refusal::Deadline)).map_err(ExchangeError::Refused),
                };
                let result = if matches!(result, Err(ExchangeError::Cancelled(_))) {
                    result
                } else {
                    match poll_fn(|cx| {
                        Poll::Ready(match cancel.as_mut().poll(cx) {
                            Poll::Ready(c) => Some(c),
                            Poll::Pending => None,
                        })
                    })
                    .await
                    {
                        Some(c) => Err(ExchangeError::Cancelled(c)),
                        None => result,
                    }
                };
                let reason = result.as_ref().err().map(|e| match e {
                    ExchangeError::Refused(r) => *r,
                    ExchangeError::Cancelled(_) => Refusal::Closed,
                });
                // Socket/resources are gone; task retains its connection unit until return.
                let _ = tx.send(result);
                event(&shared, Event::Finished(reason));
            });
        }
        drop(join_errors);
        match timeout_at(deadline, rx).await {
            Ok(Ok(result)) if Instant::now() < deadline => result,
            _ => Err(ExchangeError::Refused(Refusal::Deadline)),
        }
    }
}
async fn authorize_outbound_pre_frame(
    resources: &Resources,
    peer: (
        crate::cluster::enrollment::ClusterId,
        NodeId,
        crate::cluster::enrollment::KeyDigest,
    ),
    deadline: Instant,
    #[cfg(all(test, target_os = "linux"))] trace: Option<&GatedCallTrace>,
) -> Result<(), Refusal> {
    #[cfg(all(test, target_os = "linux"))]
    let mut probe = trace.map(|trace| {
        trace.caller("outbound applied pre-frame authorization start", None);
        peer_registry::StoreWaitProbe::new()
    });
    let authorized = resources
        .registry
        .authorize_detailed(
            peer.0,
            peer.1,
            peer.2,
            deadline,
            "peer-client",
            #[cfg(all(test, target_os = "linux"))]
            probe.as_mut(),
            #[cfg(all(test, not(target_os = "linux")))]
            None,
        )
        .await;
    #[cfg(all(test, target_os = "linux"))]
    if let (Some(trace), Some(probe)) = (trace, probe) {
        trace.caller(
            "outbound applied pre-frame authorization",
            authorized.as_ref().err().map(|reason| {
                format!(
                    "{reason:?}, busy polls: {}, last busy after start: {:?}",
                    probe.busy_polls, probe.last_busy
                )
            }),
        );
    }
    authorized.map_err(|_| Refusal::Tls)
}

async fn connect_outbound_tls(
    shared: &Shared,
    resources: &Resources,
    address: SocketAddr,
    target: NodeId,
    deadline: Instant,
    caller: &oneshot::Sender<Result<Reply, ExchangeError>>,
    #[cfg(all(test, target_os = "linux"))] trace: Option<&GatedCallTrace>,
) -> Result<
    (
        tokio_rustls::client::TlsStream<TcpStream>,
        (
            crate::cluster::enrollment::ClusterId,
            NodeId,
            crate::cluster::enrollment::KeyDigest,
        ),
    ),
    Refusal,
> {
    #[cfg(all(test, target_os = "linux"))]
    if let Some(trace) = trace {
        trace.caller("configuration start", None);
    }
    let config = resources.outbound_tls_config(target);
    #[cfg(all(test, target_os = "linux"))]
    if let Some(trace) = trace {
        trace.caller("configuration", trace_refusal(config.as_ref().err()));
    }
    let config = config?;
    stage(shared, Stage::BeforeConnect).await;
    before_dispatch(shared, deadline)?;
    if caller.is_closed() {
        return Err(Refusal::Closed);
    }
    #[cfg(all(test, target_os = "linux"))]
    if let Some(trace) = trace {
        trace.caller("connect start", None);
    }
    let socket = TcpStream::connect(address).await;
    #[cfg(all(test, target_os = "linux"))]
    if let Some(trace) = trace {
        if let Ok(socket) = &socket
            && let Ok(address) = socket.local_addr()
        {
            trace.set_source(address);
        }
        trace.caller(
            "connect",
            socket
                .as_ref()
                .err()
                .map(|error| format!("socket {:?}", error.kind())),
        );
    }
    let socket = socket.map_err(|_| Refusal::Tls)?;
    stage(shared, Stage::ClientHandshake).await;
    before_dispatch(shared, deadline)?;
    if caller.is_closed() {
        return Err(Refusal::Closed);
    }
    let name = ServerName::try_from(verify::SERVER_NAME);
    #[cfg(all(test, target_os = "linux"))]
    if let Some(trace) = trace {
        if name.is_err() {
            trace.caller("configuration", Some("server name".into()));
        } else {
            trace.caller("handshake start", None);
        }
    }
    let stream = TlsConnector::from(config)
        .connect_with(name.map_err(|_| Refusal::Tls)?, socket, |c| {
            c.set_buffer_limit(Some(SEND_BUFFER));
        })
        .await;
    #[cfg(all(test, target_os = "linux"))]
    if let Some(trace) = trace {
        trace.caller(
            "TLS server handshake",
            stream.as_ref().err().map(handshake_error),
        );
    }
    let stream = stream.map_err(|_| Refusal::Tls)?;
    let peer = AuthenticatedPeer::from_client(stream.get_ref().1)
        .and_then(AuthenticatedPeer::authenticated_identity)
        .map_err(|_| Refusal::Identity)?;
    #[cfg(test)]
    stage(shared, Stage::BeforeClientAuthorization).await;
    before_dispatch(shared, deadline)?;
    if caller.is_closed() {
        return Err(Refusal::Closed);
    }
    authorize_outbound_pre_frame(
        resources,
        peer,
        deadline,
        #[cfg(all(test, target_os = "linux"))]
        trace,
    )
    .await?;
    Ok((stream, peer))
}

async fn verify_outbound_reply_authorization(
    shared: &Shared,
    resources: &Resources,
    peer: (
        crate::cluster::enrollment::ClusterId,
        NodeId,
        crate::cluster::enrollment::KeyDigest,
    ),
    deadline: Instant,
    caller: &oneshot::Sender<Result<Reply, ExchangeError>>,
    #[cfg(all(test, target_os = "linux"))] trace: Option<&GatedCallTrace>,
) -> Result<(), Refusal> {
    before_dispatch(shared, deadline)?;
    if caller.is_closed() {
        return Err(Refusal::Closed);
    }
    #[cfg(all(test, target_os = "linux"))]
    if let Some(trace) = trace {
        trace.caller("outbound applied reply authorization start", None);
    }
    let authorized = resources
        .registry
        .authorize(peer.0, peer.1, peer.2, deadline, "peer-client")
        .await;
    #[cfg(all(test, target_os = "linux"))]
    if let Some(trace) = trace {
        trace.caller(
            "outbound applied reply authorization",
            authorized
                .as_ref()
                .err()
                .map(|reason| format!("{reason:?}")),
        );
    }
    authorized.map_err(|_| Refusal::Identity)?;
    before_dispatch(shared, deadline)?;
    if caller.is_closed() {
        return Err(Refusal::Closed);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn outbound(
    shared: &Shared,
    resources: Arc<Resources>,
    address: SocketAddr,
    target: NodeId,
    request: Request,
    handshake: OwnedSemaphorePermit,
    deadline: Instant,
    caller: &oneshot::Sender<Result<Reply, ExchangeError>>,
    #[cfg(all(test, target_os = "linux"))] trace: Option<&GatedCallTrace>,
) -> Result<Reply, Refusal> {
    before_dispatch(shared, deadline)?;
    if caller.is_closed() {
        return Err(Refusal::Closed);
    }
    request.shape(resources.cluster, resources.node)?;
    let expected = request.expected();
    let kind = request.kind().reply().map_err(|_| Refusal::Frame)?;
    let route = peer_wire::Route {
        cluster: resources.cluster,
        source: resources.node.get(),
        target: target.get(),
    };
    let frame = request.encode(route)?;
    let (mut stream, peer) = connect_outbound_tls(
        shared,
        &resources,
        address,
        target,
        deadline,
        caller,
        #[cfg(all(test, target_os = "linux"))]
        trace,
    )
    .await?;
    drop(handshake);
    stage(shared, Stage::ClientAuthenticated).await;
    before_dispatch(shared, deadline)?;
    if caller.is_closed() {
        return Err(Refusal::Closed);
    }
    if peer.0 != resources.cluster || peer.1 != target {
        return Err(Refusal::Identity);
    }
    #[cfg(test)]
    if kind == peer_wire::Kind::SnapshotReply {
        stream
            .write_all(&frame[..frame.len() - 1])
            .await
            .map_err(|_| Refusal::Frame)?;
        stream.flush().await.map_err(|_| Refusal::Frame)?;
        stage(shared, Stage::SnapshotPartialBody).await;
        send_frame(&mut stream, &frame[frame.len() - 1..]).await?;
    } else {
        send_frame(&mut stream, &frame).await?;
    }
    #[cfg(not(test))]
    send_frame(&mut stream, &frame).await?;
    #[cfg(all(test, target_os = "linux"))]
    if let Some(trace) = trace {
        trace.caller("request sent", None);
    }
    let frame = read_frame(
        &mut stream,
        peer_wire::Route {
            cluster: route.cluster,
            source: route.target,
            target: route.source,
        },
        Some(kind),
    )
    .await?;
    #[cfg(all(test, target_os = "linux"))]
    if let Some(trace) = trace {
        trace.caller("reply read", None);
    }
    stage(shared, Stage::ReplyRead).await;
    before_dispatch(shared, deadline)?;
    if caller.is_closed() {
        return Err(Refusal::Closed);
    }
    clean_end(&mut stream).await?;
    #[cfg(all(test, target_os = "linux"))]
    if let Some(trace) = trace {
        trace.caller("reply EOF", None);
    }
    let reply = Reply::decode(&frame, kind)?;
    expected.check(&reply)?;
    verify_outbound_reply_authorization(
        shared,
        &resources,
        peer,
        deadline,
        caller,
        #[cfg(all(test, target_os = "linux"))]
        trace,
    )
    .await?;
    Ok(reply)
}

pub(super) enum Request {
    Append(AppendEntriesRequest<Arx>),
    Ballot(Ballot, bool),
    Snapshot(BallotVote, Snapshot),
}
pub(super) enum Reply {
    Append(AppendResult<Arx>),
    Ballot(BallotReply, bool),
    Snapshot(openraft::raft::SnapshotResponse<Arx>),
}
pub(super) enum ExchangeError {
    Refused(Refusal),
    Cancelled(openraft::errors::ReplicationClosed),
}
enum Expected {
    Append(Option<Id>, Option<Id>, BallotVote),
    Ballot(BallotVote, Option<Id>, bool),
    Snapshot(BallotVote),
}
impl Request {
    fn kind(&self) -> peer_wire::Kind {
        match self {
            Self::Append(_) => peer_wire::Kind::AppendRequest,
            Self::Ballot(_, false) => peer_wire::Kind::VoteRequest,
            Self::Ballot(_, true) => peer_wire::Kind::PreVoteRequest,
            Self::Snapshot(..) => peer_wire::Kind::SnapshotRequest,
        }
    }
    fn expected(&self) -> Expected {
        match self {
            Self::Append(r) => Expected::Append(
                r.entries.last().map(|e| e.log_id).or(r.prev_log_id),
                r.prev_log_id,
                r.vote,
            ),
            Self::Ballot(r, p) => Expected::Ballot(r.vote, r.last_log_id, *p),
            Self::Snapshot(v, _) => Expected::Snapshot(*v),
        }
    }
    fn shape(&self, c: crate::cluster::enrollment::ClusterId, n: NodeId) -> Result<(), Refusal> {
        match self {
            Self::Append(r) => request_shape(r, n),
            Self::Ballot(r, _) => {
                if r.vote.leader_id.node_id == n.get() {
                    Ok(())
                } else {
                    Err(Refusal::Frame)
                }
            }
            Self::Snapshot(v, s) => {
                if !v.committed || v.leader_id.node_id != n.get() {
                    return Err(Refusal::Frame);
                }
                peer_wire::inspect_snapshot(c, *v, s).map_err(|_| Refusal::Frame)
            }
        }
    }
    fn encode(&self, r: peer_wire::Route) -> Result<Vec<u8>, Refusal> {
        match self {
            Self::Append(q) => peer_wire::encode_request(r, q),
            Self::Ballot(q, _) => peer_wire::encode_vote(r, self.kind(), q),
            Self::Snapshot(v, s) => peer_wire::encode_snapshot(r, *v, s),
        }
        .map_err(|_| Refusal::Frame)
    }
    fn decode(b: &[u8]) -> Result<Self, Refusal> {
        let h = peer_wire::inspect_header(b.get(..44).ok_or(Refusal::Frame)?)
            .map_err(|_| Refusal::Frame)?;
        match h.kind {
            peer_wire::Kind::AppendRequest => {
                peer_wire::decode_request(b).map(|(_, r)| Self::Append(r))
            }
            peer_wire::Kind::VoteRequest | peer_wire::Kind::PreVoteRequest => {
                peer_wire::decode_vote(b, h.kind)
                    .map(|(_, r)| Self::Ballot(r, h.kind == peer_wire::Kind::PreVoteRequest))
            }
            peer_wire::Kind::SnapshotRequest => {
                peer_wire::decode_snapshot(b).map(|(_, v, s)| Self::Snapshot(v, s))
            }
            _ => return Err(Refusal::Frame),
        }
        .map_err(|_| Refusal::Frame)
    }
}
impl Reply {
    fn encode(&self, r: peer_wire::Route) -> Result<Vec<u8>, Refusal> {
        match self {
            Self::Append(q) => peer_wire::encode_reply(r, q),
            Self::Ballot(q, p) => peer_wire::encode_vote_reply(
                r,
                if *p {
                    peer_wire::Kind::PreVoteReply
                } else {
                    peer_wire::Kind::VoteReply
                },
                q,
            ),
            Self::Snapshot(q) => peer_wire::encode_snapshot_reply(r, q),
        }
        .map_err(|_| Refusal::Frame)
    }
    fn decode(b: &[u8], k: peer_wire::Kind) -> Result<Self, Refusal> {
        match k {
            peer_wire::Kind::AppendReply => {
                peer_wire::decode_reply(b).map(|(_, r)| Self::Append(r))
            }
            peer_wire::Kind::VoteReply | peer_wire::Kind::PreVoteReply => {
                peer_wire::decode_vote_reply(b, k)
                    .map(|(_, r)| Self::Ballot(r, k == peer_wire::Kind::PreVoteReply))
            }
            peer_wire::Kind::SnapshotReply => {
                peer_wire::decode_snapshot_reply(b).map(|(_, r)| Self::Snapshot(r))
            }
            _ => return Err(Refusal::Frame),
        }
        .map_err(|_| Refusal::Frame)
    }
}
impl Expected {
    fn check(&self, reply: &Reply) -> Result<(), Refusal> {
        let valid = match (self, reply) {
            (Self::Append(last, prev, vote), Reply::Append(resp)) => {
                return reply_shape(*last, *prev, *vote, resp);
            }
            (Self::Ballot(vote, last, pre), Reply::Ballot(resp, resp_pre)) => {
                pre == resp_pre
                    && (!resp.vote_granted
                        || (resp.last_log_id <= *last
                            && if *pre {
                                matches!(
                                    resp.vote.partial_cmp(vote),
                                    Some(Ordering::Less | Ordering::Equal)
                                )
                            } else {
                                resp.vote == *vote
                            }))
            }
            (Self::Snapshot(vote), Reply::Snapshot(resp)) => matches!(
                resp.vote.partial_cmp(vote),
                Some(Ordering::Equal | Ordering::Greater)
            ),
            _ => false,
        };
        if valid { Ok(()) } else { Err(Refusal::Frame) }
    }
}
// Hands the selection on if the Engine drops the call while the fixture holds it.
#[cfg(all(test, target_os = "linux"))]
struct HeldSelection {
    shared: std::sync::Weak<Shared>,
    target: Option<NodeId>,
    selection: Option<(Arc<GatedCallTrace>, oneshot::Sender<GatedCallerOutcome>)>,
}
#[cfg(all(test, target_os = "linux"))]
impl Drop for HeldSelection {
    fn drop(&mut self) {
        if let (Some((trace, sender)), Some(shared), Some(target)) =
            (self.selection.take(), self.shared.upgrade(), self.target)
        {
            shared.hooks.reselect_gated_caller(target, trace, sender);
        }
    }
}
fn unary_error(e: &ExchangeError) -> RPCError<Arx> {
    rpc_error(match e {
        ExchangeError::Refused(r) => *r,
        ExchangeError::Cancelled(_) => Refusal::Closed,
    })
}
impl openraft::network::RaftNetworkV2<Arx> for AppendClient {
    type SnapshotData = Vec<u8>;
    async fn append_entries(
        &mut self,
        r: AppendEntriesRequest<Arx>,
        o: RPCOption,
    ) -> Result<AppendResult<Arx>, RPCError<Arx>> {
        #[cfg(all(test, target_os = "linux"))]
        if let Some((trace, observe)) = self
            .shared
            .upgrade()
            .and_then(|shared| shared.hooks.take_gated_caller(self.target))
        {
            let mut held = HeldSelection {
                shared: self.shared.clone(),
                target: self.target,
                selection: Some((trace, observe)),
            };
            held.selection.as_ref().unwrap().0.caller_released().await;
            let (trace, observe) = held.selection.take().unwrap();
            let _ = trace.entries.set(r.entries.len());
            let result = match self
                .exchange(
                    Request::Append(r),
                    o,
                    Box::pin(std::future::pending()),
                    Some(trace.clone()),
                )
                .await
            {
                Ok(Reply::Append(reply)) => Ok(reply),
                Ok(_) => Err(ExchangeError::Refused(Refusal::Frame)),
                Err(error) => Err(error),
            };
            // This is the original caller's result after exchange checks the
            // RPC deadline. The spawned outbound task can finish earlier.
            let outcome = result.as_ref().map(|_| ()).map_err(|error| match error {
                ExchangeError::Refused(reason) => *reason,
                ExchangeError::Cancelled(_) => Refusal::Closed,
            });
            trace.caller("caller returned", trace_refusal(outcome.as_ref().err()));
            let _ = observe.send(GatedCallerOutcome {
                source: trace.source.get().copied(),
                result: outcome,
            });
            return result.map_err(|e| unary_error(&e));
        }
        match self
            .exchange(
                Request::Append(r),
                o,
                Box::pin(std::future::pending()),
                #[cfg(all(test, target_os = "linux"))]
                None,
            )
            .await
            .map_err(|e| unary_error(&e))?
        {
            Reply::Append(r) => Ok(r),
            _ => Err(rpc_error(Refusal::Frame)),
        }
    }
    async fn vote(&mut self, r: Ballot, o: RPCOption) -> Result<BallotReply, RPCError<Arx>> {
        self.send_ballot(r, false, o).await
    }
    async fn pre_vote(&mut self, r: Ballot, o: RPCOption) -> Result<BallotReply, RPCError<Arx>> {
        self.send_ballot(r, true, o).await
    }
    async fn full_snapshot(
        &mut self,
        v: BallotVote,
        s: Snapshot,
        cancel: impl Future<Output = openraft::errors::ReplicationClosed> + Send + 'static,
        o: RPCOption,
    ) -> Result<openraft::raft::SnapshotResponse<Arx>, openraft::errors::StreamingError<Arx>> {
        use openraft::errors::StreamingError;
        match self
            .exchange(
                Request::Snapshot(v, s),
                o,
                Box::pin(cancel),
                #[cfg(all(test, target_os = "linux"))]
                None,
            )
            .await
        {
            Ok(Reply::Snapshot(r)) => Ok(r),
            Err(ExchangeError::Cancelled(c)) => Err(StreamingError::Closed(c)),
            Err(ExchangeError::Refused(r)) => {
                Err(StreamingError::Unreachable(Unreachable::new(&r)))
            }
            _ => Err(StreamingError::Unreachable(Unreachable::new(
                &Refusal::Frame,
            ))),
        }
    }
    async fn transfer_leader(
        &mut self,
        _: openraft::raft::TransferLeaderRequest<Arx>,
        _: RPCOption,
    ) -> Result<openraft::raft::TransferLeaderResponse<Arx>, RPCError<Arx>> {
        Err(rpc_error(Refusal::NotReady))
    }
}
impl AppendClient {
    async fn send_ballot(
        &mut self,
        r: Ballot,
        p: bool,
        o: RPCOption,
    ) -> Result<BallotReply, RPCError<Arx>> {
        match self
            .exchange(
                Request::Ballot(r, p),
                o,
                Box::pin(std::future::pending()),
                #[cfg(all(test, target_os = "linux"))]
                None,
            )
            .await
            .map_err(|e| unary_error(&e))?
        {
            Reply::Ballot(r, _) => Ok(r),
            _ => Err(rpc_error(Refusal::Frame)),
        }
    }
}
