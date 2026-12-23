#[cfg(target_os = "linux")]
#[tokio::test]
async fn gated_call_observer_ignores_unrelated_handshake_during_dispatch_gate() {
    let f = Fixture::new();
    add_learner_membership(&f.sm);
    let learner = learner_image(&f, 1, true, &f.sm);
    let spy = rpc_spy(false);
    let (mut owner, address) = listen_learner_for_test(&f, &f.sm, learner, spy.clone()).await;
    let hold = gate(&owner, Stage::BeforeDispatch);
    let mut shared_events = events(&owner);
    let trace = Arc::new(GatedCallTrace::default());
    trace.entry.set(Instant::now()).unwrap();
    owner.observe_gated_inbound(&trace);

    let exchange = timeout(OBSERVE, async {
        let mut stream = connect(f.client_config(&f.client, 2), address)
            .await
            .unwrap_or_else(|_| panic!("selected TLS connection failed"));
        let source = stream
            .get_ref()
            .0
            .local_addr()
            .unwrap_or_else(|_| panic!("selected socket source was unavailable"));
        let frame = peer_wire::encode_request(route(), &heartbeat()).unwrap();
        assert!(
            send_frame(&mut stream, &frame, false).await.is_ok(),
            "selected frame write failed"
        );
        assert!(observe(&mut shared_events, Event::Stage(Stage::BeforeDispatch)).await);

        // The accept task can publish stages before connect reports the source.
        trace.set_source(source);
        let mut cursor = 0;
        for expected in [
            Stage::ServerHandshake,
            Stage::ServerAuthenticated,
            Stage::RequestRead,
            Stage::BeforeDispatch,
        ] {
            let (peer, _, event) = trace.next_server_event(&mut cursor).await.unwrap();
            assert!(
                peer == source,
                "observed stage came from a different connection"
            );
            assert_eq!(event, Event::Stage(expected));
        }

        // The second socket stays in TLS while the selected call is gated.
        let unrelated = TcpStream::connect(address)
            .await
            .unwrap_or_else(|_| panic!("unrelated connection failed"));
        let unrelated_source = unrelated
            .local_addr()
            .unwrap_or_else(|_| panic!("unrelated socket source was unavailable"));
        assert!(
            unrelated_source != source,
            "control needs two distinct connections"
        );
        assert_eq!(
            shared_events.recv().await,
            Some(Event::Stage(Stage::ServerHandshake))
        );
        assert!(spy.calls.lock().unwrap().is_empty());
        release(&owner, Stage::BeforeDispatch, &hold);

        let (peer, _, event) = trace.next_server_event(&mut cursor).await.unwrap();
        assert!(
            peer == source,
            "observed dispatch came from a different connection"
        );
        assert!(matches!(event, Event::LearnerDispatch(_)));
        for expected in [Event::Stage(Stage::BeforeReply), Event::Finished(None)] {
            let (peer, _, event) = trace.next_server_event(&mut cursor).await.unwrap();
            assert!(
                peer == source,
                "observed reply came from a different connection"
            );
            assert_eq!(event, expected);
        }
        let stages = trace
            .inbound
            .lock()
            .unwrap()
            .iter()
            .filter(|(peer, _)| *peer == source)
            .map(|(_, (_, stage, _))| *stage)
            .collect::<Vec<_>>();
        assert!(stages.ends_with(&[
            "dispatch start",
            "dispatch returned",
            "reply send start",
            "reply send returned",
            "finished",
        ]));
        assert!(
            trace
                .server_events
                .lock()
                .unwrap()
                .unrelated
                .iter()
                .any(|(_, event)| *event == Event::Stage(Stage::ServerHandshake))
        );
        assert!(
            read_frame(&mut stream).await.is_ok(),
            "selected reply read failed"
        );
        assert!(
            clean_eof(&mut stream).await.is_ok(),
            "selected socket did not finish cleanly"
        );
        drop(unrelated);
        frame
    })
    .await;
    release(&owner, Stage::BeforeDispatch, &hold);
    assert!(bounded_close(&mut owner).await.is_ok());
    let frame = exchange.expect("gated exchange observation elapsed");
    assert!(
        spy.calls.lock().unwrap().as_slice() == [frame],
        "selected frame must be the only dispatch"
    );
}

// Poll the actual socket future with the store held. Paused Tokio time
// places release on the chosen side of the acquisition deadline.
async fn poll_while_store_is_held<F: Future>(
    sm: &SmAdapter,
    mut exchange: Pin<&mut F>,
    release_stage: impl FnOnce(),
    expire: bool,
) -> Option<F::Output> {
    use std::task::{Context, Waker};
    let sm = sm.clone();
    let (locked, ready) = oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let holder = tokio::task::spawn_blocking(move || {
        let _store = sm.0.lock().unwrap();
        locked.send(()).unwrap();
        let _ = wait.recv();
    });
    ready.await.unwrap();

    tokio::time::pause();
    release_stage();
    assert!(
        exchange
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending(),
        "contended authorization must yield before returning"
    );
    let result = if expire {
        tokio::time::advance(Duration::from_millis(20)).await;
        match exchange.poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(result) => Some(result),
            Poll::Pending => panic!("authorization did not refuse at its deadline"),
        }
    } else {
        None
    };
    drop(release);
    holder.await.unwrap();
    result
}

async fn strict_client_waits_for_applied_store(expire: bool, reply_delay: Option<Duration>) {
    let f = Fixture::new();
    let (_dir, sm, mut sender, spy, mut receiver, mut receiver_events, address) =
        setup_strict_client_pair(&f).await;
    let reply_gate = reply_delay.map(|delay| (gate(&receiver, Stage::BeforeReply), delay));
    let mut sender_events = events(&sender);
    let boundary = Stage::BeforeClientAuthorization;
    let hold = gate(&sender, boundary);
    let authenticated = gate(&sender, Stage::ClientAuthenticated);
    #[cfg(target_os = "linux")]
    let trace = {
        let trace = GatedCallTrace::default();
        trace.entry.set(Instant::now()).unwrap();
        trace
    };
    {
        let (resources, handshake) = acquire_outbound_handles(&sender);
        let (caller, _reply) = oneshot::channel();
        let mut exchange = std::pin::pin!(outbound(
            &sender.shared,
            resources,
            address,
            node(2),
            Request::Append(heartbeat()),
            handshake,
            Instant::now() + OBSERVE,
            &caller,
            #[cfg(target_os = "linux")]
            Some(&trace),
        ));
        tokio::select! {
            _ = &mut exchange => panic!("outbound finished before its authorization boundary"),
            reached = observe(&mut sender_events, Event::Stage(boundary)) => assert!(reached),
        }
        let expired = poll_while_store_is_held(
            &sm,
            exchange.as_mut(),
            || release(&sender, boundary, &hold),
            expire,
        )
        .await;
        // Model reply readiness that reaches the runtime only after real
        // time, as loopback delivery can on a slow hosted runner.
        if let Some((reply, delay)) = reply_gate {
            std::thread::spawn(move || {
                std::thread::sleep(delay);
                reply.add_permits(64);
            });
        }
        let result = if let Some(result) = expired {
            tokio::time::resume();
            result
        } else {
            // Finish the store poll and authorization on the paused clock.
            // Resume before the request and reply need real socket
            // readiness; a paused runtime would auto-advance to the next
            // transport deadline while loopback data is still in flight.
            tokio::select! {
                _ = exchange.as_mut() => panic!("outbound finished before its authenticated gate"),
                reached = observe(&mut sender_events, Event::Stage(Stage::ClientAuthenticated)) => assert!(reached),
            }
            tokio::time::resume();
            release(&sender, Stage::ClientAuthenticated, &authenticated);
            exchange.await
        };
        if expire {
            assert!(matches!(result, Err(Refusal::Tls)));
        } else {
            assert!(matches!(result, Ok(Reply::Append(Ok(_)))));
        }
        #[cfg(target_os = "linux")]
        {
            let stages = trace.caller.lock().unwrap();
            if expire {
                assert!(matches!(
                    stages.last(),
                    Some((_, "outbound applied pre-frame authorization", Some(error)))
                        if error.starts_with("StoreBusy, busy polls: 1,")
                ));
            } else {
                let labels = stages
                    .iter()
                    .map(|(_, stage, _)| *stage)
                    .collect::<Vec<_>>();
                assert!(labels.ends_with(&[
                    "request sent",
                    "reply read",
                    "reply EOF",
                    "outbound applied reply authorization start",
                    "outbound applied reply authorization",
                ]));
            }
        }
    }
    assert_strict_receiver_outcome(&mut receiver_events, &spy, expire).await;
    assert!(bounded_close(&mut sender).await.is_ok());
    assert!(bounded_close(&mut receiver).await.is_ok());
}

type StrictClientPair = (
    tempfile::TempDir,
    SmAdapter,
    TransportOwner,
    Arc<RpcSpy>,
    TransportOwner,
    mpsc::Receiver<Event>,
    SocketAddr,
);

async fn setup_strict_client_pair(f: &Fixture) -> StrictClientPair {
    let dir = private_temp();
    let mut local_store = StateStore::open(
        dir.path(),
        Init {
            cluster: CLUSTER,
            first_free: node(3),
        },
    )
    .unwrap();
    local_store
        .install(&f.sm.0.lock().unwrap().snapshot())
        .unwrap();
    let sm = SmAdapter(Arc::new(Mutex::new(local_store)));
    let sender = TransportOwner::new(
        CLUSTER,
        node(1),
        &sm,
        Credentials {
            root: f.root.clone(),
            leaf: f.client.cert.clone(),
            key: f.client.private_key(),
            time: Arc::new(pki::FixedTime(1001)),
        },
        rpc_spy(false),
    )
    .unwrap();
    let spy = rpc_spy(false);
    let mut receiver = f.owner(2, spy.clone());
    let receiver_events = events(&receiver);
    let address = listening(&mut receiver).await;
    (dir, sm, sender, spy, receiver, receiver_events, address)
}

fn acquire_outbound_handles(
    sender: &TransportOwner,
) -> (Arc<Resources>, tokio::sync::OwnedSemaphorePermit) {
    let resources = sender
        .shared
        .state
        .lock()
        .unwrap()
        .resources
        .clone()
        .unwrap();
    let handshake = sender
        .shared
        .handshakes
        .clone()
        .try_acquire_owned()
        .unwrap();
    (resources, handshake)
}

async fn assert_strict_receiver_outcome(
    receiver_events: &mut mpsc::Receiver<Event>,
    spy: &RpcSpy,
    expire: bool,
) {
    let mut request_read = false;
    let finished = timeout(OBSERVE, async {
        while let Some(event) = receiver_events.recv().await {
            request_read |= event == Event::Stage(Stage::RequestRead);
            if let Event::Finished(reason) = event {
                return reason;
            }
        }
        panic!("receiver observation closed")
    })
    .await
    .unwrap();
    assert_eq!(request_read, !expire);
    assert_eq!(finished, expire.then_some(Refusal::Frame));
    assert_eq!(spy.calls.lock().unwrap().len(), usize::from(!expire));
}

#[tokio::test]
async fn strict_client_authorizes_after_store_release_within_budget() {
    strict_client_waits_for_applied_store(false, None).await;
}

#[tokio::test]
async fn strict_client_authorizes_after_store_release_with_delayed_reply() {
    strict_client_waits_for_applied_store(false, Some(Duration::from_millis(5))).await;
}

#[tokio::test]
async fn strict_client_refuses_before_writing_when_store_outlasts_budget() {
    strict_client_waits_for_applied_store(true, None).await;
}

async fn dispatch_waits_for_applied_store(learner: bool, expire: bool) {
    let f = Fixture::new();
    let learner = learner.then(|| {
        add_learner_membership(&f.sm);
        learner_image(&f, 1, true, &f.sm)
    });
    let spy = rpc_spy(false);
    let credentials = Credentials {
        root: f.root.clone(),
        leaf: f.server.cert.clone(),
        key: f.server.private_key(),
        time: Arc::new(pki::FixedTime(1001)),
    };
    let resources =
        make_resources_for_learner(CLUSTER, node(2), &f.sm, credentials, spy.clone(), learner)
            .unwrap();
    let (mut owner, _) = TransportOwner::pending_founder(CLUSTER, node(2));
    let hold = gate(&owner, Stage::BeforeDispatch);
    let reply = gate(&owner, Stage::BeforeReply);
    let mut events = events(&owner);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let handshake = owner.shared.handshakes.clone().try_acquire_owned().unwrap();
    let frame = peer_wire::encode_request(route(), &heartbeat()).unwrap();

    {
        let mut server = std::pin::pin!(async {
            let (socket, _) = listener.accept().await.unwrap();
            inbound(
                &owner.shared,
                resources,
                socket,
                handshake,
                Instant::now() + INBOUND_BUDGET,
                #[cfg(target_os = "linux")]
                None,
            )
            .await
        });
        let mut client = std::pin::pin!(exchange_learner_for_test(
            address,
            f.client_config(&f.client, 2),
            &frame,
        ));
        tokio::select! {
            result = &mut server => panic!("server finished before dispatch gate: {result:?}"),
            result = &mut client => panic!("client finished before dispatch gate: {result:?}"),
            reached = observe(&mut events, Event::Stage(Stage::BeforeDispatch)) => assert!(reached),
        }

        let expired = poll_while_store_is_held(
            &f.sm,
            server.as_mut(),
            || release(&owner, Stage::BeforeDispatch, &hold),
            expire,
        )
        .await;
        if let Some(refusal) = expired {
            tokio::time::resume();
            assert_eq!(refusal, Err(Refusal::Identity));
            assert!(client.await.is_err());
        } else {
            // Finish the 4 ms authorization check on the paused clock.
            // Resume before the reply needs real socket readiness.
            tokio::select! {
                result = &mut server => panic!("server finished before reply gate: {result:?}"),
                reached = observe(&mut events, Event::Stage(Stage::BeforeReply)) => assert!(reached),
            }
            tokio::time::resume();
            release(&owner, Stage::BeforeReply, &reply);
            let (server_result, client_result) = tokio::join!(server, client);
            assert_eq!(server_result, Ok(()));
            client_result.expect("client must read a complete reply and clean EOF");
        }
    }
    if expire {
        assert!(spy.calls.lock().unwrap().is_empty());
    } else {
        assert_eq!(spy.calls.lock().unwrap().as_slice(), &[frame]);
    }
    assert!(bounded_close(&mut owner).await.is_ok());
}

#[tokio::test]
async fn learner_dispatch_yields_to_runtime_while_applied_store_is_busy() {
    dispatch_waits_for_applied_store(true, false).await;
}

#[tokio::test]
async fn strict_dispatch_authorizes_after_store_release_within_budget() {
    dispatch_waits_for_applied_store(false, false).await;
}

#[tokio::test]
async fn strict_dispatch_refuses_when_store_outlasts_budget() {
    dispatch_waits_for_applied_store(false, true).await;
}

#[cfg(target_os = "linux")]
#[test]
fn held_gated_selection_moves_on_only_before_its_exchange_entry() {
    let hooks = TestHooks::default();
    let trace = Arc::new(GatedCallTrace::default());
    let (sender, mut receiver) = tokio::sync::oneshot::channel();
    *hooks.gated_caller.lock().unwrap() = Some((node(2), trace.clone(), sender));
    assert!(hooks.take_gated_caller(Some(node(3))).is_none());
    let (taken, sender) = hooks.take_gated_caller(Some(node(2))).unwrap();
    assert!(Arc::ptr_eq(&taken, &trace));
    assert!(hooks.take_gated_caller(Some(node(2))).is_none());

    // Dropped while held: the next call to the same target takes it.
    hooks.reselect_gated_caller(node(2), taken, sender);
    assert_eq!(trace.reselected.load(AtomicOrdering::Relaxed), 1);
    let (taken, sender) = hooks.take_gated_caller(Some(node(2))).unwrap();

    // Once the call has entered its exchange, a drop is a real outcome.
    trace.entry.set(Instant::now()).unwrap();
    hooks.reselect_gated_caller(node(2), taken, sender);
    assert!(hooks.take_gated_caller(Some(node(2))).is_none());
    assert_eq!(trace.reselected.load(AtomicOrdering::Relaxed), 1);
    assert!(receiver.try_recv().is_err());
}
