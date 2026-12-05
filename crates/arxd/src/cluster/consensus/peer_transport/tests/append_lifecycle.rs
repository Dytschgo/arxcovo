#[tokio::test]
async fn original_inbound_deadline_spans_authenticated_phase_and_missing_request_terminator() {
    let f = Fixture::new();
    let spy = Spy::exact(None);
    let mut owner = f.owner(2, spy.clone());
    let mut rx = events(&owner);
    let handshake_gate = gate(&owner, Stage::ServerAuthenticated);
    let request_gate = gate(&owner, Stage::RequestRead);
    let address = listening(&mut owner).await;
    let mut stream = connect(f.client_config(&f.client, 2), address)
        .await
        .unwrap();
    let authenticated = observe(&mut rx, Event::Stage(Stage::ServerAuthenticated)).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(4)).await;
    tokio::time::resume();
    release(&owner, Stage::ServerAuthenticated, &handshake_gate);
    let written = stream.write_all(&independent_heartbeat()).await;
    let flushed = stream.flush().await;
    let framed = observe(&mut rx, Event::Stage(Stage::RequestRead)).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(1100)).await;
    tokio::time::resume();
    release(&owner, Stage::RequestRead, &request_gate);
    let expired = observe(&mut rx, Event::Finished(Some(Refusal::Deadline))).await;
    drop(stream);
    let closed = bounded_close(&mut owner).await;
    let recovered = reclaimed(&owner);
    assert!(
        authenticated
            && written.is_ok()
            && flushed.is_ok()
            && framed
            && expired
            && closed.is_ok()
            && recovered
    );
    assert_eq!(spy.count(), 0);
}
#[tokio::test]
async fn silent_inbound_socket_expires_before_any_rpc_metadata() {
    let f = Fixture::new();
    let spy = Spy::exact(None);
    let mut owner = f.owner(2, spy.clone());
    let mut rx = events(&owner);
    let hold = gate(&owner, Stage::ServerHandshake);
    let address = listening(&mut owner).await;
    let socket = TcpStream::connect(address).await.unwrap();
    let admitted = observe(&mut rx, Event::Stage(Stage::ServerHandshake)).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::time::resume();
    release(&owner, Stage::ServerHandshake, &hold);
    let expired = observe(&mut rx, Event::Finished(Some(Refusal::Deadline))).await;
    drop(socket);
    let closed = bounded_close(&mut owner).await;
    let recovered = reclaimed(&owner);
    assert!(admitted && expired && closed.is_ok() && recovered);
    assert_eq!(spy.count(), 0);
}
#[tokio::test]
async fn complete_request_without_close_notify_expires_in_real_terminator_read() {
    let f = Fixture::new();
    let spy = Spy::exact(None);
    let mut owner = f.owner(2, spy.clone());
    let mut rx = events(&owner);
    let address = listening(&mut owner).await;
    let mut stream = connect(f.client_config(&f.client, 2), address)
        .await
        .unwrap();
    let written = stream.write_all(&independent_heartbeat()).await;
    let flushed = stream.flush().await;
    let framed = observe(&mut rx, Event::Stage(Stage::RequestRead)).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::time::resume();
    let expired = observe(&mut rx, Event::Finished(Some(Refusal::Deadline))).await;
    drop(stream);
    let closed = bounded_close(&mut owner).await;
    assert!(
        written.is_ok()
            && flushed.is_ok()
            && framed
            && expired
            && closed.is_ok()
            && reclaimed(&owner)
    );
    assert_eq!(spy.count(), 0);
}

#[tokio::test]
async fn outbound_expiry_before_connect_refuses_without_dial_and_zero_budget_is_lazy() {
    use futures_util::FutureExt;
    let f = Fixture::new();
    let mut owner = f.owner(1, Spy::exact(None));
    let mut rx = events(&owner);
    let hold = gate(&owner, Stage::BeforeConnect);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut client = owner.loopback_client(2, address);
    let zero = client
        .append_entries(heartbeat(), RPCOption::new(Duration::ZERO))
        .await;
    let overflow = client
        .append_entries(heartbeat(), RPCOption::new(Duration::MAX))
        .await;
    let mut malformed = heartbeat();
    malformed.prev_log_id = Some(log_id(1, 1, u64::MAX));
    malformed.entries = vec![Entry {
        log_id: log_id(2, 1, 0),
        payload: EntryPayload::Blank,
    }];
    let bad_shape = client
        .append_entries(malformed, RPCOption::new(OBSERVE))
        .await;
    let peer = tokio::spawn(async move {
        client
            .append_entries(heartbeat(), RPCOption::new(Duration::from_secs(2)))
            .await
    });
    let reached = observe(&mut rx, Event::Stage(Stage::BeforeConnect)).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::time::resume();
    release(&owner, Stage::BeforeConnect, &hold);
    let result = join_peer(peer).await;
    let no_dial = listener.accept().now_or_never().is_none();
    let closed = bounded_close(&mut owner).await;
    let recovered = reclaimed(&owner);
    assert!(
        zero.is_err()
            && overflow.is_err()
            && bad_shape.is_err()
            && reached
            && matches!(result, Some(Ok(Err(_))))
            && no_dial
            && closed.is_ok()
            && recovered
    );
}
#[tokio::test]
async fn numeric_address_policy_and_invalid_notready_closed_clients_never_dial() {
    use futures_util::FutureExt;
    for address in ["192.168.1.2:443", "100.64.0.2:8443", "[fd00::2]:443"] {
        assert!(endpoint(address).is_ok());
    }
    for address in [
        "127.0.0.1:443",
        "[::1]:443",
        "0.0.0.0:443",
        "[::]:443",
        "224.0.0.1:443",
        "[ff02::1]:443",
        "255.255.255.255:443",
        "[::ffff:192.168.1.2]:443",
        "[fe80::1%3]:443",
        "192.168.1.2:0",
        "192.168.001.2:443",
        "[FD00::2]:443",
        "localhost:443",
        "https://192.168.1.2:443",
    ] {
        assert_eq!(endpoint(address), Err(Refusal::Address));
    }
    let f = Fixture::new();
    let mut owner = f.owner(1, Spy::exact(None));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let lazy = owner.loopback_client(2, address);
    let before = owner.shared.connections.available_permits();
    let tasks = owner.shared.state.lock().unwrap().tasks.len();
    let invalid = owner
        .client(2, &address.to_string())
        .append_entries(heartbeat(), RPCOption::new(OBSERVE))
        .await;
    let target = owner
        .loopback_client(0, address)
        .append_entries(heartbeat(), RPCOption::new(OBSERVE))
        .await;
    owner.shared.state.lock().unwrap().resources.take();
    let notready = lazy
        .clone()
        .append_entries(heartbeat(), RPCOption::new(OBSERVE))
        .await;
    let closed = bounded_close(&mut owner).await;
    let denied = lazy
        .clone()
        .append_entries(heartbeat(), RPCOption::new(OBSERVE))
        .await;
    let no_dial = listener.accept().now_or_never().is_none();
    assert!(
        before == 32
            && tasks == 0
            && invalid.is_err()
            && target.is_err()
            && notready.is_err()
            && closed.is_ok()
            && denied.is_err()
            && no_dial
            && reclaimed(&owner)
    );
}

#[tokio::test]
async fn four_shared_handshake_units_refuse_fifth_inbound_and_outbound_without_queueing() {
    use futures_util::FutureExt;
    let f = Fixture::new();
    let spy = Spy::exact(None);
    let mut owner = f.owner(1, spy.clone());
    let mut rx = events(&owner);
    let hold = gate(&owner, Stage::ServerHandshake);
    let address = listening(&mut owner).await;
    let mut peers = Vec::new();
    let mut reached = 0;
    for _ in 0..4 {
        let config = f.client_config(&f.server, 1);
        peers.push(tokio::spawn(async move { connect(config, address).await }));
        if observe(&mut rx, Event::Stage(Stage::ServerHandshake)).await {
            reached += 1;
        }
    }
    let charged = owner.shared.connections.available_permits() == 28
        && owner.shared.handshakes.available_permits() == 0;
    let outbound_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let outbound_address = outbound_listener.local_addr().unwrap();
    let outgoing = owner
        .loopback_client(2, outbound_address)
        .append_entries(heartbeat(), RPCOption::new(OBSERVE))
        .await;
    let no_dial = outbound_listener.accept().now_or_never().is_none();
    let fifth = TcpStream::connect(address).await;
    let refused = observe(&mut rx, Event::Refused(Refusal::Busy)).await;
    release(&owner, Stage::ServerHandshake, &hold);
    let mut handshakes = 0;
    for peer in peers {
        if let Some(Ok(Ok(stream))) = join_peer(peer).await {
            handshakes += 1;
            drop(stream);
        }
    }
    drop(fifth);
    let closed = bounded_close(&mut owner).await;
    let recovered = reclaimed(&owner);
    assert!(
        reached == 4
            && charged
            && outgoing.is_err()
            && no_dial
            && refused
            && handshakes == 4
            && closed.is_ok()
            && recovered
    );
    assert_eq!(spy.count(), 0);
}
fn spawn_held_tls_echo_peer(
    remote_listener: TcpListener,
    config: Arc<rustls::ServerConfig>,
    release_rx: oneshot::Receiver<()>,
) -> tokio::task::JoinHandle<io::Result<()>> {
    tokio::spawn(async move {
        let mut streams = Vec::new();
        for _ in 0..4 {
            let (socket, _) = remote_listener.accept().await?;
            streams.push(
                TlsAcceptor::from(config.clone())
                    .accept_with(socket, |c| c.set_buffer_limit(Some(65536)))
                    .await?,
            );
        }
        let _ = release_rx.await;
        for mut stream in streams {
            let _ = read_frame(&mut stream).await?;
            clean_eof(&mut stream).await?;
            send_frame(
                &mut stream,
                &peer_wire::encode_reply(reverse(), &Ok(None)).unwrap(),
                false,
            )
            .await?;
        }
        Ok::<_, io::Error>(())
    })
}

#[tokio::test]
async fn thirty_two_shared_established_tasks_bound_inbound_and_outbound_admission() {
    use futures_util::FutureExt;
    let f = Fixture::new();
    let spy = Spy::exact(None);
    let mut owner = f.owner(1, spy.clone());
    let mut rx = events(&owner);
    let inbound_hold = gate(&owner, Stage::ServerAuthenticated);
    let outbound_hold = gate(&owner, Stage::ClientAuthenticated);
    let address = listening(&mut owner).await;
    let inbound_config = f.client_config(&f.server, 1);
    let remote_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote_address = remote_listener.local_addr().unwrap();
    let config = f.server_config(&f.server);
    let (release_tx, release_rx) = oneshot::channel();
    let extra_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let extra_address = extra_listener.local_addr().unwrap();
    // The fixture freezes only Tokio policy time while all 32 real socket/TLS
    // exchanges are established. A bounded blocking observer inhibits Tokio's
    // automatic clock jump; it performs no handshake, crypto or transport I/O.
    let (clock_tx, clock_rx) = std::sync::mpsc::channel();
    let (clock_started_tx, clock_started_rx) = oneshot::channel();
    let clock_guard = tokio::task::spawn_blocking(move || {
        let _ = clock_started_tx.send(());
        clock_rx.recv_timeout(OBSERVE).is_ok()
    });
    let clock_started = timeout(OBSERVE, clock_started_rx).await;
    tokio::time::pause();
    let mut inbound = Vec::new();
    let mut reached = 0;
    for _ in 0..28 {
        let peer = timeout(OBSERVE, connect(inbound_config.clone(), address)).await;
        if let Ok(Ok(peer)) = peer {
            inbound.push(peer);
        }
        if observe(&mut rx, Event::Stage(Stage::ServerAuthenticated)).await {
            reached += 1;
        }
    }
    let remote = spawn_held_tls_echo_peer(remote_listener, config, release_rx);
    let mut callers = Vec::new();
    for _ in 0..4 {
        let mut client = owner.loopback_client(2, remote_address);
        callers.push(tokio::spawn(async move {
            client
                .append_entries(heartbeat(), RPCOption::new(OBSERVE))
                .await
        }));
        if observe(&mut rx, Event::Stage(Stage::ClientAuthenticated)).await {
            reached += 1;
        }
    }
    let full = owner.shared.connections.available_permits() == 0
        && owner.shared.handshakes.available_permits() == 4;
    let refused_outbound = owner
        .loopback_client(2, extra_address)
        .append_entries(heartbeat(), RPCOption::new(OBSERVE))
        .await;
    let no_dial = extra_listener.accept().now_or_never().is_none();
    let extra_inbound = TcpStream::connect(address).await;
    let refused_inbound = observe(&mut rx, Event::Refused(Refusal::Busy)).await;
    release(&owner, Stage::ServerAuthenticated, &inbound_hold);
    drop(inbound);
    drop(extra_inbound);
    release(&owner, Stage::ClientAuthenticated, &outbound_hold);
    let _ = release_tx.send(());
    let mut completed = 0;
    for caller in callers {
        if matches!(join_peer(caller).await, Some(Ok(Ok(Ok(None))))) {
            completed += 1;
        }
    }
    let remote_result = join_peer(remote).await;
    tokio::time::resume();
    let _ = clock_tx.send(());
    let clock_joined = clock_guard.await;
    // A later explicit call is admitted after the completed tasks are reaped.
    let mut later = owner.loopback_client(2, extra_address);
    let later_call = tokio::spawn(async move {
        later
            .append_entries(heartbeat(), RPCOption::new(Duration::from_millis(200)))
            .await
    });
    let admitted_later = timeout(OBSERVE, extra_listener.accept()).await.is_ok();
    let _ = join_peer(later_call).await;
    let closed = bounded_close(&mut owner).await;
    let recovered = reclaimed(&owner);
    assert!(
        matches!(clock_started, Ok(Ok(())))
            && matches!(clock_joined, Ok(true))
            && reached == 32
            && full
            && refused_outbound.is_err()
            && no_dial
            && refused_inbound
            && completed == 4
            && matches!(remote_result, Some(Ok(Ok(()))))
            && admitted_later
            && closed.is_ok()
            && recovered
    );
    assert_eq!(spy.count(), 0);
}
#[tokio::test]
async fn dropped_outbound_callers_keep_owned_units_until_handshake_or_reply_task_finishes() {
    for phase in [Stage::ClientHandshake, Stage::ReplyRead] {
        let f = Fixture::new();
        let spy = Spy::exact(Some(Ok(None)));
        let mut server = f.owner(2, spy.clone());
        let address = listening(&mut server).await;
        let mut owner = f.owner(1, Spy::exact(None));
        let mut rx = events(&owner);
        let hold = gate(&owner, phase);
        let mut client = owner.loopback_client(2, address);
        let caller = tokio::spawn(async move {
            client
                .append_entries(heartbeat(), RPCOption::new(OBSERVE))
                .await
        });
        let reached = observe(&mut rx, Event::Stage(phase)).await;
        caller.abort();
        let joined = caller.await;
        let charged = owner.shared.connections.available_permits() == 31
            && owner.shared.handshakes.available_permits()
                == if phase == Stage::ClientHandshake {
                    3
                } else {
                    4
                };
        release(&owner, phase, &hold);
        let finished = observe(&mut rx, Event::Finished(Some(Refusal::Closed))).await;
        let closed = bounded_close(&mut owner).await;
        let server_closed = bounded_close(&mut server).await;
        assert!(
            reached
                && joined.is_err()
                && charged
                && finished
                && closed.is_ok()
                && server_closed.is_ok()
                && reclaimed(&owner)
                && reclaimed(&server)
        );
        assert_eq!(spy.count(), usize::from(phase == Stage::ReplyRead));
    }
}

#[tokio::test]
async fn close_fences_admission_and_dispatch_across_real_socket_phases() {
    use futures_util::FutureExt;
    for phase in [
        Stage::ServerHandshake,
        Stage::ServerAuthenticated,
        Stage::RequestRead,
        Stage::BeforeDispatch,
        Stage::BeforeReply,
    ] {
        let f = Fixture::new();
        let spy = Spy::exact(Some(Ok(None)));
        let mut owner = f.owner(2, spy.clone());
        let mut rx = events(&owner);
        let hold = gate(&owner, phase);
        let address = listening(&mut owner).await;
        let config = f.client_config(&f.client, 2);
        let peer = tokio::spawn(async move {
            let mut stream = connect(config, address).await?;
            send_frame(&mut stream, &independent_heartbeat(), false).await?;
            read_frame(&mut stream).await
        });
        let reached = observe(&mut rx, Event::Stage(phase)).await;
        let mut closing = Box::pin(owner.close());
        let pending = closing.as_mut().now_or_never().is_none();
        drop(closing);
        let closed_gate = owner.shared.state.lock().unwrap().closed;
        let denied = owner
            .loopback_client(1, address)
            .append_entries(heartbeat(), RPCOption::new(OBSERVE))
            .await;
        release(&owner, phase, &hold);
        let peer_result = join_peer(peer).await;
        let closed = bounded_close(&mut owner).await;
        assert!(
            reached
                && pending
                && closed_gate
                && denied.is_err()
                && peer_result.is_some()
                && closed.is_ok()
                && reclaimed(&owner)
        );
        assert_eq!(spy.count(), usize::from(phase == Stage::BeforeReply));
    }
}
#[tokio::test]
async fn dispatcher_task_panic_is_joined_and_close_remains_unclean() {
    let f = Fixture::new();
    let spy = Arc::new(Spy {
        calls: Mutex::new(vec![]),
        answer: Mutex::new(None),
        unavailable: false,
        panic: true,
        entered: Mutex::new(None),
        gate: None,
    });
    let mut owner = f.owner(2, spy.clone());
    let result = raw_request(&f, &mut owner, &independent_heartbeat(), false).await;
    let closed = bounded_close(&mut owner).await;
    assert!(result.is_err());
    assert_eq!(closed, Err(Refusal::Unclean));
    assert!(reclaimed(&owner));
    assert_eq!(spy.count(), 1);
}
struct PanicPayload {
    owner: std::sync::Weak<Shared>,
    dropped: Arc<std::sync::atomic::AtomicUsize>,
}
impl Drop for PanicPayload {
    fn drop(&mut self) {
        let unlocked = self
            .owner
            .upgrade()
            .is_some_and(|owner| owner.state.try_lock().is_ok());
        self.dropped.store(
            if unlocked { 2 } else { 1 },
            std::sync::atomic::Ordering::SeqCst,
        );
    }
}
struct PanicDispatcher {
    owner: Mutex<Option<std::sync::Weak<Shared>>>,
    dropped: Arc<std::sync::atomic::AtomicUsize>,
    calls: std::sync::atomic::AtomicUsize,
}
impl AppendDispatch for PanicDispatcher {
    fn append(&self, _request: AppendEntriesRequest<Arx>) -> DispatchFuture {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let owner = self.owner.lock().unwrap().clone().unwrap();
        let dropped = self.dropped.clone();
        Box::pin(async move { std::panic::panic_any(PanicPayload { owner, dropped }) })
    }
}
#[tokio::test]
async fn joined_panic_payload_destructor_runs_outside_ownership_gate() {
    let f = Fixture::new();
    let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dispatch = Arc::new(PanicDispatcher {
        owner: Mutex::new(None),
        dropped: dropped.clone(),
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let mut owner = f.owner(2, dispatch.clone());
    *dispatch.owner.lock().unwrap() = Some(Arc::downgrade(&owner.shared));
    let result = raw_request(&f, &mut owner, &independent_heartbeat(), false).await;
    let closed = bounded_close(&mut owner).await;
    assert!(result.is_err());
    assert_eq!(closed, Err(Refusal::Unclean));
    assert!(reclaimed(&owner));
    assert_eq!(dispatch.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(dropped.load(std::sync::atomic::Ordering::SeqCst), 2);
}
#[tokio::test]
async fn cancelled_close_retains_original_deadline_aborted_tasks_and_keeper_until_join() {
    use futures_util::FutureExt;
    let f = Fixture::new();
    let spy = Spy::exact(None);
    let mut owner = f.owner(2, spy.clone());
    let mut rx = events(&owner);
    let work_hold = gate(&owner, Stage::ServerAuthenticated);
    let abort_hold = gate(&owner, Stage::CloseAborted);
    let address = listening(&mut owner).await;
    let stream = connect(f.client_config(&f.client, 2), address)
        .await
        .unwrap();
    let reached = observe(&mut rx, Event::Stage(Stage::ServerAuthenticated)).await;
    let shared = owner.shared.clone();
    let mut closing = Box::pin(owner.close());
    let first_pending = closing.as_mut().now_or_never().is_none();
    drop(closing);
    let original = shared.state.lock().unwrap().close_deadline;
    let kept_after_cancel = {
        let state = shared.state.lock().unwrap();
        state.closed && state.keeper.is_some() && !state.close.finished && !state.tasks.is_empty()
    };
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::time::resume();
    let mut closing = Box::pin(owner.close());
    let abort_pending = closing.as_mut().now_or_never().is_none();
    drop(closing);
    let at_abort = observe(&mut rx, Event::Stage(Stage::CloseAborted)).await;
    let kept_before_join = {
        let state = shared.state.lock().unwrap();
        state.keeper.is_some()
            && !state.close.finished
            && state.close.aborting
            && state.close_deadline == original
    };
    release(&owner, Stage::ServerAuthenticated, &work_hold);
    release(&owner, Stage::CloseAborted, &abort_hold);
    let closed = bounded_close(&mut owner).await;
    drop(stream);
    assert!(
        reached
            && first_pending
            && kept_after_cancel
            && abort_pending
            && at_abort
            && kept_before_join
    );
    assert_eq!(closed, Err(Refusal::Unclean));
    assert!(reclaimed(&owner));
    assert_eq!(spy.count(), 0);
}
#[tokio::test]
async fn cancelled_close_during_dispatch_keeps_store_until_resumed_close_joins() {
    use futures_util::FutureExt;
    let f = Fixture::new();
    let hold = Arc::new(Semaphore::new(0));
    let (entered_tx, entered_rx) = oneshot::channel();
    let spy = Arc::new(Spy {
        calls: Mutex::new(vec![]),
        answer: Mutex::new(Some(Ok(None))),
        unavailable: false,
        panic: false,
        entered: Mutex::new(Some(entered_tx)),
        gate: Some(hold.clone()),
    });
    let mut owner = f.owner(2, spy.clone());
    let address = listening(&mut owner).await;
    let config = f.client_config(&f.client, 2);
    let peer = tokio::spawn(async move {
        let mut stream = connect(config, address).await?;
        send_frame(&mut stream, &independent_heartbeat(), false).await?;
        read_frame(&mut stream).await
    });
    let entered = timeout(OBSERVE, entered_rx).await;
    let shared = owner.shared.clone();
    let mut closing = Box::pin(owner.close());
    let pending = closing.as_mut().now_or_never().is_none();
    drop(closing);
    let retained = {
        let state = shared.state.lock().unwrap();
        state.closed && state.keeper.is_some() && !state.tasks.is_empty()
    };
    hold.add_permits(1);
    let closed = bounded_close(&mut owner).await;
    let peer_result = join_peer(peer).await;
    assert!(
        matches!(entered, Ok(Ok(())))
            && pending
            && retained
            && closed.is_ok()
            && peer_result.is_some()
            && reclaimed(&owner)
    );
    assert_eq!(spy.count(), 1);
}
#[tokio::test]
async fn successful_close_releases_store_with_clients_shared_dispatcher_and_configs_retained() {
    let f = Fixture::new();
    let released = f.sm.0.lock().unwrap().released();
    let weak = Arc::downgrade(&f.sm.0);
    let spy = Spy::exact(None);
    let mut owner = f.owner(1, spy.clone());
    let shared = owner.shared.clone();
    let config = f.client_config(&f.client, 2);
    let registry = peer_registry::registry(&f.sm);
    let client = owner.loopback_client(2, "127.0.0.1:1".parse().unwrap());
    let before = Arc::strong_count(&f.sm.0);
    let closed = bounded_close(&mut owner).await;
    let after = Arc::strong_count(&f.sm.0);
    let recovered = reclaimed(&owner);
    drop(f.sm);
    let gone = weak.upgrade().is_none();
    let acknowledged = released.is_set();
    let denied = client
        .clone()
        .append_entries(heartbeat(), RPCOption::new(OBSERVE))
        .await;
    let callback = registry(CLUSTER, node(1), f.client.digest());
    assert!(
        before == 2
            && closed.is_ok()
            && after == 1
            && recovered
            && gone
            && acknowledged
            && denied.is_err()
            && callback.is_err()
    );
    drop((client, shared, spy, config, registry));
}

#[tokio::test]
async fn cancelled_close_retains_aborted_outbound_task_until_join() {
    use futures_util::FutureExt;

    let f = Fixture::new();
    let mut owner = f.owner(1, Spy::exact(None));
    let mut rx = events(&owner);
    let work_hold = gate(&owner, Stage::ClientAuthenticated);
    let abort_hold = gate(&owner, Stage::CloseAborted);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let config = f.server_config(&f.server);
    let mut client = owner.loopback_client(2, address);
    let option = RPCOption::new(Duration::from_secs(30));
    let exceeds_grace = option.soft_ttl() > CLOSE_BUDGET;
    let (remote_authenticated_tx, remote_authenticated_rx) = oneshot::channel();
    let (clock_tx, clock_rx) = std::sync::mpsc::channel();
    let (clock_started_tx, clock_started_rx) = oneshot::channel();

    // Freeze policy time through real TLS setup and the two close cancellations.
    // The bounded observer prevents automatic time jumps and performs no TLS or I/O.
    // All fallible fixture setup precedes its start; cleanup precedes assertions.
    let clock_guard = tokio::task::spawn_blocking(move || {
        let _ = clock_started_tx.send(());
        clock_rx.recv_timeout(OBSERVE).is_ok()
    });
    let clock_started = timeout(OBSERVE, clock_started_rx).await;
    tokio::time::pause();
    let remote = tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        let mut stream = TlsAcceptor::from(config)
            .accept_with(socket, |connection| {
                connection.set_buffer_limit(Some(65536));
            })
            .await?;
        let tls13 = stream.get_ref().1.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
        let _ = remote_authenticated_tx.send(tls13);
        // The client is held after actual TLS authentication, before any frame write.
        Ok::<_, io::Error>(read_frame(&mut stream).await.is_err())
    });
    let caller = tokio::spawn(async move { client.append_entries(heartbeat(), option).await });
    let authenticated = observe(&mut rx, Event::Stage(Stage::ClientAuthenticated)).await;
    let remote_authenticated = timeout(OBSERVE, remote_authenticated_rx).await;
    let shared = owner.shared.clone();

    let mut closing = Box::pin(owner.close());
    let first_pending = closing.as_mut().now_or_never().is_none();
    drop(closing);
    let original_deadline = shared.state.lock().unwrap().close_deadline;
    let first_cancel_retained = {
        let state = shared.state.lock().unwrap();
        state.closed && !state.tasks.is_empty() && state.keeper.is_some() && !state.close.finished
    };

    // The RPC's soft TTL outlives the original five-second close grace.
    // One poll on this current-thread runtime issues abort without scheduling its
    // task to completion or acknowledging its JoinSet record.
    tokio::time::advance(CLOSE_BUDGET + Duration::from_secs(1)).await;
    let mut closing = Box::pin(owner.close());
    let abort_pending = closing.as_mut().now_or_never().is_none();
    let observed_abort = rx
        .try_recv()
        .is_ok_and(|event| event == Event::Stage(Stage::CloseAborted));
    let at_abort = {
        let state = shared.state.lock().unwrap();
        state.close.aborting
            && !state.tasks.is_empty()
            && state.keeper.is_some()
            && !state.close.finished
            && state.close_deadline == original_deadline
    };
    drop(closing);
    let second_cancel_retained = {
        let state = shared.state.lock().unwrap();
        state.close.aborting
            && !state.tasks.is_empty()
            && state.keeper.is_some()
            && !state.close.finished
            && state.close_deadline == original_deadline
    };
    release(&owner, Stage::ClientAuthenticated, &work_hold);
    release(&owner, Stage::CloseAborted, &abort_hold);
    tokio::time::resume();
    let closed = bounded_close(&mut owner).await;
    let caller_result = join_peer(caller).await;
    let remote_result = join_peer(remote).await;
    let recovered = reclaimed(&owner);
    let _ = clock_tx.send(());
    let clock_joined = clock_guard.await;

    assert!(
        exceeds_grace
            && matches!(clock_started, Ok(Ok(())))
            && authenticated
            && matches!(remote_authenticated, Ok(Ok(true)))
            && first_pending
            && original_deadline.is_some()
            && first_cancel_retained
            && abort_pending
            && at_abort
            && second_cancel_retained
            && observed_abort
            && matches!(caller_result, Some(Ok(Err(_))))
            && matches!(remote_result, Some(Ok(Ok(true))))
            && matches!(clock_joined, Ok(true))
    );
    assert_eq!(closed, Err(Refusal::Unclean));
    assert!(recovered);
}
