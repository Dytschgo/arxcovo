#[tokio::test]
async fn rpc_ballot_exact_semantics_over_tls() {
    use openraft::network::NetVote;
    for pre in [false, true] {
        for deny in [false, true] {
            let f = Fixture::new();
            let spy = rpc_spy(deny);
            let mut receiver = f.owner(2, spy.clone());
            let address = listening(&mut receiver).await;
            let mut sender = f.owner(1, Spy::exact(None));
            let mut client = sender.loopback_client(2, address);
            let r = ballot_request();
            let expected = peer_wire::encode_vote(
                route(),
                if pre {
                    peer_wire::Kind::PreVoteRequest
                } else {
                    peer_wire::Kind::VoteRequest
                },
                &r,
            )
            .unwrap();
            let result = if pre {
                client
                    .pre_vote(r, RPCOption::new(Duration::from_secs(4)))
                    .await
            } else {
                client.vote(r, RPCOption::new(Duration::from_secs(4))).await
            };
            let a = sender.close().await;
            let b = receiver.close().await;
            assert!(a.is_ok() && b.is_ok() && reclaimed(&sender) && reclaimed(&receiver));
            let reply = result.unwrap();
            assert_eq!(reply.vote_granted, !deny);
            assert_eq!(
                reply.vote,
                if pre {
                    vote(StoredVote {
                        term: 2,
                        node: 1,
                        committed: false,
                    })
                } else {
                    ballot_request().vote
                }
            );
            assert_eq!(reply.last_log_id, Some(log_id(1, 1, 0)));
            assert_eq!(*spy.calls.lock().unwrap(), vec![expected]);
        }
    }
}
#[tokio::test]
async fn rpc_snapshot_exact_blob_and_metadata_over_tls() {
    use openraft::network::NetSnapshot;
    let fixture = Fixture::new();
    let spy = rpc_spy(false);
    let mut receiver = fixture.owner(2, spy.clone());
    let address = listening(&mut receiver).await;
    let mut sender = fixture.owner(1, Spy::exact(None));
    let mut client = sender.loopback_client(2, address);
    let ballot = heartbeat().vote;
    let snapshot = full_snapshot(&fixture);
    let expected = peer_wire::encode_snapshot(route(), ballot, &snapshot).unwrap();
    let result = client
        .full_snapshot(
            ballot,
            snapshot,
            std::future::pending(),
            RPCOption::new(Duration::from_secs(4)),
        )
        .await;
    let sender_close = sender.close().await;
    let receiver_close = receiver.close().await;
    assert!(
        sender_close.is_ok()
            && receiver_close.is_ok()
            && reclaimed(&sender)
            && reclaimed(&receiver)
    );
    assert_eq!(result.unwrap().vote, ballot);
    assert_eq!(*spy.calls.lock().unwrap(), vec![expected]);
}
#[tokio::test]
async fn rpc_snapshot_independent_mismatches_zero_dispatch() {
    let f = Fixture::new();
    let valid = peer_wire::encode_snapshot(route(), heartbeat().vote, &full_snapshot(&f)).unwrap();
    let mut cases = Vec::new();
    for offset in [52, 60, 61, 69, 77, 85, 86, valid.len() - 1] {
        let mut b = valid.clone();
        b[offset] ^= 1;
        cases.push(b);
    }
    let mut old = valid.clone();
    old[4] = 1;
    cases.push(old);
    for b in cases {
        let spy = rpc_spy(false);
        let mut receiver = f.owner(2, spy.clone());
        let result = raw_request(&f, &mut receiver, &b, false).await;
        let closed = receiver.close().await;
        assert!(closed.is_ok() && reclaimed(&receiver));
        assert!(result.is_err());
        assert!(spy.calls.lock().unwrap().is_empty());
    }
    let mut huge = full_snapshot(&f);
    huge.snapshot = vec![0; 16385];
    assert!(peer_wire::encode_snapshot(route(), heartbeat().vote, &huge).is_err());
}
#[tokio::test]
async fn rpc_ballot_sender_route_and_final_registry_refusals() {
    for pre in [false, true] {
        for substitution in 0..5 {
            let f = Fixture::new();
            let spy = rpc_spy(false);
            let mut receiver = f.owner(2, spy.clone());
            let kind = if pre {
                peer_wire::Kind::PreVoteRequest
            } else {
                peer_wire::Kind::VoteRequest
            };
            let mut r = ballot_request();
            let mut rt = route();
            match substitution {
                0 => r.vote.leader_id.node_id = 2,
                1 => rt.source = 2,
                2 => rt.target = 1,
                3 => rt.cluster = [2; 16],
                _ => {}
            }
            let bytes = peer_wire::encode_vote(rt, kind, &r).unwrap();
            let result = if substitution == 4 {
                let gate = gate(&receiver, Stage::BeforeDispatch);
                let mut events = events(&receiver);
                let addr = listening(&mut receiver).await;
                let config = f.client_config(&f.client, 2);
                let work = tokio::spawn(async move {
                    let mut stream = connect(config, addr).await?;
                    send_frame(&mut stream, &bytes, false).await?;
                    read_frame(&mut stream).await
                });
                let observed = observe(&mut events, Event::Stage(Stage::BeforeDispatch)).await;
                let removed = f.remove(1);
                gate.add_permits(1);
                let out = work.await;
                match out {
                    Ok(out) if observed && removed => out,
                    _ => Err(io::Error::other("observation")),
                }
            } else {
                raw_request(&f, &mut receiver, &bytes, false).await
            };
            let closed = receiver.close().await;
            assert!(closed.is_ok() && reclaimed(&receiver));
            assert!(result.is_err());
            assert!(spy.calls.lock().unwrap().is_empty());
        }
    }
}
#[tokio::test]
async fn rpc_snapshot_cancellation_and_pending_weak_factory() {
    use openraft::network::{NetSnapshot, NetVote, RaftNetworkFactory};
    let fixture = Fixture::new();
    let credentials = Credentials {
        root: fixture.root.clone(),
        leaf: fixture.client.cert.clone(),
        key: fixture.client.private_key(),
        time: Arc::new(pki::FixedTime(1001)),
    };
    let (mut owner, mut factory) = TransportOwner::pending(CLUSTER, node(1), credentials);
    factory.loopback = true;
    let target = openraft::BasicNode::new("127.0.0.1:43182");
    let mut client = factory.new_client(2, &target).await;
    let heartbeat_client = factory.new_heartbeat_client(2, &target).await;
    let snapshot_client = factory.new_snapshot_client(2, &target).await;
    let pending = client
        .pre_vote(ballot_request(), RPCOption::new(Duration::from_secs(4)))
        .await;
    let cancel = openraft::errors::ReplicationClosed::new("test cancellation");
    let result = client
        .full_snapshot(
            heartbeat().vote,
            full_snapshot(&fixture),
            std::future::ready(cancel),
            RPCOption::new(Duration::from_secs(4)),
        )
        .await;
    let untouched = owner.shared.connections.available_permits() == 32
        && owner.shared.handshakes.available_permits() == 4
        && owner.shared.state.lock().unwrap().tasks.is_empty();
    let closed = owner.close().await;
    drop(owner);
    assert!(closed.is_ok() && untouched && pending.is_err());
    assert!(matches!(
        result,
        Err(openraft::errors::StreamingError::Closed(_))
    ));
    assert_eq!(factory.shared.strong_count(), 0);
    drop((heartbeat_client, snapshot_client));
    assert!(
        client
            .pre_vote(ballot_request(), RPCOption::new(Duration::from_secs(4)))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn rpc_snapshot_cancel_owned_future_at_tls_and_reply_phases() {
    use openraft::network::NetSnapshot;
    for phase in [
        Stage::ClientHandshake,
        Stage::ClientAuthenticated,
        Stage::ReplyRead,
        Stage::SnapshotPartialBody,
    ] {
        let f = Fixture::new();
        let spy = rpc_spy(false);
        let mut receiver = f.owner(2, spy.clone());
        let address = listening(&mut receiver).await;
        let mut sender = f.owner(1, Spy::exact(None));
        let hold = gate(&sender, phase);
        let mut events = events(&sender);
        let mut client = sender.loopback_client(2, address);
        let snapshot = full_snapshot(&f);
        let (cancel, rx) = oneshot::channel();
        let reason = openraft::errors::ReplicationClosed::new("exact owned cancel");
        let expected = reason.clone();
        let call = tokio::spawn(async move {
            client
                .full_snapshot(
                    heartbeat().vote,
                    snapshot,
                    async move { rx.await.unwrap_or(reason) },
                    RPCOption::new(Duration::from_secs(4)),
                )
                .await
        });
        let reached = observe(&mut events, Event::Stage(phase)).await;
        let charged = sender.shared.connections.available_permits() == 31
            && (phase != Stage::SnapshotPartialBody
                || sender.shared.handshakes.available_permits() == 4);
        let _ = cancel.send(expected.clone());
        let result = call.await;
        release(&sender, phase, &hold);
        let a = sender.close().await;
        let b = receiver.close().await;
        assert!(
            reached
                && charged
                && a.is_ok()
                && b.is_ok()
                && reclaimed(&sender)
                && reclaimed(&receiver)
        );
        assert!(
            matches!(result,Ok(Err(openraft::errors::StreamingError::Closed(ref c))) if *c==expected)
        );
        if phase == Stage::ReplyRead {
            assert_eq!(spy.calls.lock().unwrap().len(), 1);
        } else {
            assert!(spy.calls.lock().unwrap().is_empty());
        }
    }
}
#[tokio::test]
async fn rpc_attach_once_close_and_observed_dispatch_failure() {
    use openraft::network::{NetVote, RaftNetworkFactory};
    let f = Fixture::new();
    let credentials = || Credentials {
        root: f.root.clone(),
        leaf: f.server.cert.clone(),
        key: f.server.private_key(),
        time: Arc::new(pki::FixedTime(1001)),
    };
    let (mut owner, factory) = TransportOwner::pending(CLUSTER, node(2), credentials());
    let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reserved.local_addr().unwrap();
    let first = owner.attach_reserved(&f.sm, Spy::exact(None), reserved, address);
    let again = owner.begin_attach();
    let health = owner.health();
    let mut sender = f.owner(1, Spy::exact(None));
    let mut client = sender.loopback_client(2, address);
    let result = client
        .pre_vote(ballot_request(), RPCOption::new(Duration::from_secs(4)))
        .await;
    let failed = owner.health();
    let closed = owner.close().await;
    let sender_closed = sender.close().await;
    let after_close = owner.begin_attach();
    drop(owner);
    assert!(
        first.is_ok()
            && again.is_err()
            && health == Health::Ready
            && result.is_err()
            && failed == Health::EngineUnavailable
            && closed.is_ok()
            && sender_closed.is_ok()
            && after_close.is_err()
    );
    assert_eq!(factory.shared.strong_count(), 0);
    let (mut failed, mut factory) = TransportOwner::pending(CLUSTER, node(2), credentials());
    factory.loopback = true;
    let held = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = held.local_addr().unwrap();
    // Production endpoint refusal is terminal too, without consuming the reservation.
    let result = failed
        .attach(&f.sm, Spy::exact(None), &address.to_string())
        .await;
    let duplicate = failed.begin_attach();
    let mut client = factory
        .new_client(1, &openraft::BasicNode::new(address.to_string()))
        .await;
    let refused = client
        .pre_vote(ballot_request(), RPCOption::new(Duration::from_secs(4)))
        .await;
    let closed = failed.close().await;
    drop(held);
    assert!(
        result.is_err()
            && duplicate.is_err()
            && refused.is_err()
            && closed.is_ok()
            && reclaimed(&failed)
    );
}
#[tokio::test]
async fn rpc_snapshot_does_not_hold_heartbeat_client_and_stream_is_sequential() {
    use futures_util::StreamExt;
    use openraft::network::{NetSnapshot, NetStreamAppend, NetTransferLeader};
    let fixture = Fixture::new();
    let hold = Arc::new(Semaphore::new(0));
    let (entered, rx) = oneshot::channel();
    let spy = Arc::new(RpcSpy {
        calls: Mutex::new(Vec::new()),
        deny: false,
        snapshot_vote: None,
        snapshot_gate: Some(hold.clone()),
        snapshot_entered: Mutex::new(Some(entered)),
    });
    let mut receiver = fixture.owner(2, spy.clone());
    let address = listening(&mut receiver).await;
    let mut sender = fixture.owner(1, Spy::exact(None));
    let mut snapshot_client = sender.loopback_client(2, address);
    let mut heartbeat_client = sender.loopback_client(2, address);
    let snapshot = full_snapshot(&fixture);
    let pending = tokio::spawn(async move {
        snapshot_client
            .full_snapshot(
                heartbeat().vote,
                snapshot,
                std::future::pending(),
                RPCOption::new(Duration::from_secs(4)),
            )
            .await
    });
    let observed = timeout(OBSERVE, rx).await.is_ok_and(|r| r.is_ok());
    let heartbeat_result = heartbeat_client
        .append_entries(heartbeat(), RPCOption::new(Duration::from_secs(4)))
        .await;
    hold.add_permits(1);
    let snapshot_result = pending.await;
    let input = vec![heartbeat(), entries()];
    let expected: Vec<_> = input
        .iter()
        .map(|r| peer_wire::encode_request(route(), r).unwrap())
        .collect();
    let output = match heartbeat_client
        .stream_append(
            futures_util::stream::iter(input),
            RPCOption::new(Duration::from_secs(4)),
        )
        .await
    {
        Ok(stream) => stream.collect::<Vec<_>>().await,
        Err(e) => vec![Err(e)],
    };
    let before = sender.shared.connections.available_permits();
    let transfer = heartbeat_client
        .transfer_leader(
            openraft::raft::TransferLeaderRequest::new(heartbeat().vote, 2, None),
            RPCOption::new(Duration::from_secs(4)),
        )
        .await;
    let unchanged = sender.shared.connections.available_permits() == before;
    let sender_close = sender.close().await;
    let receiver_close = receiver.close().await;
    assert!(
        sender_close.is_ok()
            && receiver_close.is_ok()
            && reclaimed(&sender)
            && reclaimed(&receiver)
    );
    assert!(
        observed
            && matches!(heartbeat_result, Ok(Ok(None)))
            && matches!(snapshot_result, Ok(Ok(_)))
            && transfer.is_err()
            && unchanged
    );
    assert_eq!(output.len(), 2);
    assert!(matches!(output[0], Ok(Ok(None))));
    assert!(matches!(output[1],Ok(Ok(Some(pos))) if pos==log_id(7,1,1)));
    assert_eq!(&spy.calls.lock().unwrap()[2..], expected.as_slice());
    // A protocol conflict terminates the pinned sequential stream after one RPC.
    assert_conflict_terminates_sequential_stream(&fixture).await;
}

async fn assert_conflict_terminates_sequential_stream(fixture: &Fixture) {
    use futures_util::StreamExt;
    use openraft::network::NetStreamAppend;
    let spy = Spy::exact(Some(Err(AppendError::Conflict {
        log_id: log_id(1, 1, 0),
        hint: None,
    })));
    let mut receiver = fixture.owner(2, spy.clone());
    let address = listening(&mut receiver).await;
    let mut sender = fixture.owner(1, Spy::exact(None));
    let mut client = sender.loopback_client(2, address);
    let mut conflict_req = heartbeat();
    conflict_req.prev_log_id = Some(log_id(1, 1, 0));
    let output = match client
        .stream_append(
            futures_util::stream::iter(vec![conflict_req, heartbeat()]),
            RPCOption::new(Duration::from_secs(4)),
        )
        .await
    {
        Ok(stream) => stream.collect::<Vec<_>>().await,
        Err(e) => vec![Err(e)],
    };
    let sender_close = sender.close().await;
    let receiver_close = receiver.close().await;
    assert!(
        sender_close.is_ok()
            && receiver_close.is_ok()
            && reclaimed(&sender)
            && reclaimed(&receiver)
    );
    assert_eq!(output.len(), 1);
    assert!(matches!(output[0], Ok(Err(AppendError::Conflict { .. }))));
    assert_eq!(spy.count(), 1);
}
#[tokio::test]
async fn rpc_all_new_methods_fail_closed_on_final_registry_remove_contention_and_poison() {
    for method in 0..3 {
        for failure in 0..3 {
            let f = Fixture::new();
            let spy = rpc_spy(false);
            let mut receiver = f.owner(2, spy.clone());
            let hold = gate(&receiver, Stage::BeforeDispatch);
            let mut events = events(&receiver);
            let address = listening(&mut receiver).await;
            let bytes = if method == 2 {
                peer_wire::encode_snapshot(route(), heartbeat().vote, &full_snapshot(&f)).unwrap()
            } else {
                peer_wire::encode_vote(
                    route(),
                    if method == 0 {
                        peer_wire::Kind::VoteRequest
                    } else {
                        peer_wire::Kind::PreVoteRequest
                    },
                    &ballot_request(),
                )
                .unwrap()
            };
            let config = f.client_config(&f.client, 2);
            let work = tokio::spawn(async move {
                let mut stream = connect(config, address).await?;
                send_frame(&mut stream, &bytes, false).await?;
                read_frame(&mut stream).await
            });
            let observed = observe(&mut events, Event::Stage(Stage::BeforeDispatch)).await;
            let mut guard = None;
            let fenced = match failure {
                0 => f.remove(1),
                1 => {
                    guard = f.sm.0.lock().ok();
                    guard.is_some()
                }
                _ => {
                    let sm = f.sm.clone();
                    std::thread::spawn(move || {
                        let _guard = sm.0.lock().unwrap();
                        panic!("synthetic registry poison")
                    })
                    .join()
                    .is_err()
                }
            };
            release(&receiver, Stage::BeforeDispatch, &hold);
            // Contention is held through the actual refusal, then released before close.
            let result = work.await;
            drop(guard);
            let closed = receiver.close().await;
            assert!(observed && fenced && closed.is_ok() && reclaimed(&receiver));
            assert!(matches!(result, Ok(Err(_))));
            assert!(spy.calls.lock().unwrap().is_empty());
        }
    }
}

async fn recording_call(mut c: AppendClient, method: u8, s: Snapshot) -> bool {
    use openraft::network::{NetSnapshot, NetVote};
    let o = RPCOption::new(Duration::from_secs(4));
    match method {
        0 => c.vote(ballot_request(), o).await.is_ok(),
        1 => c.pre_vote(ballot_request(), o).await.is_ok(),
        2 => c
            .full_snapshot(heartbeat().vote, s, std::future::pending(), o)
            .await
            .is_ok(),
        _ => c.append_entries(heartbeat(), o).await.is_ok(),
    }
}
#[tokio::test]
async fn rpc_new_methods_reauthorize_target_after_reply() {
    for method in 0..3 {
        let fixture = Fixture::new();
        let spy = rpc_spy(false);
        let mut receiver = fixture.owner(2, spy.clone());
        let address = listening(&mut receiver).await;
        let mut sender = fixture.owner(1, Spy::exact(None));
        let hold = gate(&sender, Stage::ReplyRead);
        let mut rx = events(&sender);
        let client = sender.loopback_client(2, address);
        let snapshot = full_snapshot(&fixture);
        let call = tokio::spawn(recording_call(client, method, snapshot));
        let reached = observe(&mut rx, Event::Stage(Stage::ReplyRead)).await;
        let removed = fixture.remove(2);
        release(&sender, Stage::ReplyRead, &hold);
        let result = call.await;
        let sender_close = sender.close().await;
        let receiver_close = receiver.close().await;
        assert!(reached && removed && matches!(result, Ok(false)));
        assert_eq!(spy.calls.lock().unwrap().len(), 1);
        assert!(
            sender_close.is_ok()
                && receiver_close.is_ok()
                && reclaimed(&sender)
                && reclaimed(&receiver)
        );
    }
}
#[tokio::test]
async fn rpc_snapshot_preserves_higher_vote_result() {
    use openraft::network::NetSnapshot;
    let f = Fixture::new();
    let higher = vote(StoredVote {
        term: 9,
        node: 2,
        committed: true,
    });
    let spy = Arc::new(RpcSpy {
        calls: Mutex::new(Vec::new()),
        deny: false,
        snapshot_vote: Some(higher),
        snapshot_gate: None,
        snapshot_entered: Mutex::new(None),
    });
    let mut receiver = f.owner(2, spy.clone());
    let address = listening(&mut receiver).await;
    let mut sender = f.owner(1, Spy::exact(None));
    let result = sender
        .loopback_client(2, address)
        .full_snapshot(
            heartbeat().vote,
            full_snapshot(&f),
            std::future::pending(),
            RPCOption::new(Duration::from_secs(4)),
        )
        .await;
    let a = sender.close().await;
    let b = receiver.close().await;
    assert_eq!(result.unwrap().vote, higher);
    assert_eq!(spy.calls.lock().unwrap().len(), 1);
    assert!(a.is_ok() && b.is_ok() && reclaimed(&sender) && reclaimed(&receiver));
}
#[tokio::test]
async fn rpc_new_method_caller_loss_and_close_races() {
    for method in 0..3 {
        for close_first in [false, true] {
            let f = Fixture::new();
            let spy = rpc_spy(false);
            let mut receiver = f.owner(2, spy.clone());
            let address = listening(&mut receiver).await;
            let mut sender = f.owner(1, Spy::exact(None));
            let hold = gate(&sender, Stage::ClientAuthenticated);
            let mut rx = events(&sender);
            let c = sender.loopback_client(2, address);
            let call = tokio::spawn(recording_call(c, method, full_snapshot(&f)));
            let reached = observe(&mut rx, Event::Stage(Stage::ClientAuthenticated)).await;
            let charged = sender.shared.connections.available_permits() == 31;
            let mut close_pending = true;
            if close_first {
                // Poll close once to fence admission; cancellation retains original owner.
                use futures_util::FutureExt;
                close_pending = sender.close().now_or_never().is_none();
            } else {
                call.abort();
            }
            release(&sender, Stage::ClientAuthenticated, &hold);
            let result = call.await;
            let a = sender.close().await;
            let b = receiver.close().await;
            assert!(
                reached
                    && charged
                    && close_pending
                    && (result.is_err() || matches!(result, Ok(false)))
            );
            assert!(spy.calls.lock().unwrap().is_empty());
            assert!(a.is_ok() && b.is_ok() && reclaimed(&sender) && reclaimed(&receiver));
        }
    }
}
#[tokio::test]
async fn rpc_mixed_methods_share_established_and_handshake_limits() {
    for handshake in [false, true] {
        let f = Fixture::new();
        let spy = rpc_spy(false);
        let mut receiver = f.owner(2, spy.clone());
        let address = listening(&mut receiver).await;
        let mut sender = f.owner(1, Spy::exact(None));
        let phase = if handshake {
            Stage::ClientHandshake
        } else {
            Stage::ClientAuthenticated
        };
        let hold = gate(&sender, phase);
        let mut rx = events(&sender);
        let n = if handshake { 4 } else { 32 };
        let mut calls = Vec::new();
        let mut reached = true;
        for i in 0..n {
            calls.push(tokio::spawn(recording_call(
                sender.loopback_client(2, address),
                u8::try_from(i % 4).unwrap(),
                full_snapshot(&f),
            )));
            reached &= observe(&mut rx, Event::Stage(phase)).await;
        }
        let charged = sender.shared.connections.available_permits() == 32 - n
            && sender.shared.handshakes.available_permits() == if handshake { 0 } else { 4 };
        let mut refused = true;
        for method in 0..4 {
            refused &= !recording_call(
                sender.loopback_client(2, address),
                method,
                full_snapshot(&f),
            )
            .await;
        }
        hold.add_permits(n);
        let mut completed = true;
        for c in calls {
            completed &= c.await.is_ok_and(|v| v);
        }
        let a = sender.close().await;
        let b = receiver.close().await;
        assert!(reached && charged && refused && completed);
        assert_eq!(spy.calls.lock().unwrap().len(), n);
        assert!(a.is_ok() && b.is_ok() && reclaimed(&sender) && reclaimed(&receiver));
    }
}
#[tokio::test]
async fn rpc_partial_attach_and_publish_after_close_release_resources() {
    let f = Fixture::new();
    let credentials = || Credentials {
        root: f.root.clone(),
        leaf: f.server.cert.clone(),
        key: f.server.private_key(),
        time: Arc::new(pki::FixedTime(1001)),
    };
    for wrong_address in [true, false] {
        let (mut owner, factory) = TransportOwner::pending(CLUSTER, node(2), credentials());
        let baseline = Arc::strong_count(&f.sm.0);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let result = if wrong_address {
            owner.attach_reserved(
                &f.sm,
                rpc_spy(false),
                listener,
                "127.0.0.1:1".parse().unwrap(),
            )
        } else {
            let c = owner.begin_attach().unwrap();
            let resources = make_resources(CLUSTER, node(2), &f.sm, c, rpc_spy(false)).unwrap();
            let closed = owner.close().await;
            assert!(closed.is_ok());
            owner.publish(&f.sm, resources, listener)
        };
        let closed = owner.close().await;
        let rebound = TcpListener::bind(addr).await;
        assert!(result.is_err() && closed.is_ok() && reclaimed(&owner));
        assert_eq!(Arc::strong_count(&f.sm.0), baseline);
        assert!(rebound.is_ok());
        assert!(factory.shared.upgrade().is_some());
    }
}

// Independent wire construction deliberately bypasses the codec's sender checks.
fn independent_snapshot_frame(
    cluster: [u8; 16],
    position: (u64, u64, u64),
    membership_position: (u64, u64, u64),
    membership: &[u8],
    blob: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    for n in [7u64, 1] {
        body.extend(n.to_be_bytes());
    }
    body.push(1); // committed vote
    body.push(1);
    for n in [position.0, position.1, position.2] {
        body.extend(n.to_be_bytes());
    }
    body.push(1);
    for n in [
        membership_position.0,
        membership_position.1,
        membership_position.2,
    ] {
        body.extend(n.to_be_bytes());
    }
    body.extend(u16::try_from(membership.len()).unwrap().to_be_bytes());
    body.extend(membership);
    body.extend(u16::try_from(blob.len()).unwrap().to_be_bytes());
    body.extend(blob);
    let mut frame = b"ARXP".to_vec();
    frame.extend([2, 7, 0, 0]);
    frame.extend(u32::try_from(body.len()).unwrap().to_be_bytes());
    frame.extend(cluster);
    frame.extend(1u64.to_be_bytes());
    frame.extend(2u64.to_be_bytes());
    frame.extend(body);
    frame
}
#[tokio::test]
async fn rpc_snapshot_nondefault_membership_independent_binding_matrix() {
    use super::super::{MembershipBlob, WireMembership};
    let f = Fixture::new();
    let membership = |voter, address: &str| {
        WireMembership::new(
            vec![std::collections::BTreeSet::from([voter])],
            BTreeMap::from([(1, "127.0.0.1:43181".into()), (2, address.into())]),
        )
        .unwrap()
        .encode()
        .unwrap()
    };
    let m = membership(1, "127.0.0.1:43182");
    f.sm.0
        .lock()
        .unwrap()
        .apply(
            LogPos {
                term: 1,
                leader: 1,
                index: 1,
            },
            &StoredEntry::Membership(MembershipBlob::new(m.clone()).unwrap()),
        )
        .unwrap();
    let blob = f.sm.0.lock().unwrap().snapshot();
    let valid = independent_snapshot_frame(CLUSTER, (1, 1, 1), (1, 1, 1), &m, &blob);
    // Independent positive bytes must agree with canonical decoder before negatives.
    let (_, v, snap) = peer_wire::decode_snapshot(&valid).unwrap();
    assert_ne!(
        snap.meta.last_membership,
        openraft::StoredMembership::default()
    );
    assert_eq!(
        peer_wire::encode_snapshot(route(), v, &snap).unwrap(),
        valid
    );
    let config = membership(2, "127.0.0.1:43182");
    let address = membership(1, "127.0.0.1:43184");
    let mut corrupt = blob.clone();
    corrupt[10] ^= 1;
    let mut digest = blob.clone();
    let last = digest.len() - 1;
    digest[last] ^= 1;
    let foreign_blob = foreign_cluster_snapshot_blob(&f, &m);
    let mut oversized_header = valid[..44].to_vec();
    oversized_header[8..12].copy_from_slice(&20552u32.to_be_bytes());
    let cases = [
        oversized_header,
        independent_snapshot_frame(CLUSTER, (1, 1, 1), (1, 1, 1), &m, &foreign_blob),
        independent_snapshot_frame(CLUSTER, (1, 1, 2), (1, 1, 1), &m, &blob),
        independent_snapshot_frame(CLUSTER, (1, 1, 1), (1, 1, 0), &m, &blob),
        independent_snapshot_frame(CLUSTER, (1, 1, 1), (1, 1, 1), &config, &blob),
        independent_snapshot_frame(CLUSTER, (1, 1, 1), (1, 1, 1), &address, &blob),
        independent_snapshot_frame([2; 16], (1, 1, 1), (1, 1, 1), &m, &blob),
        independent_snapshot_frame(CLUSTER, (1, 1, 1), (1, 1, 1), &m, &corrupt),
        independent_snapshot_frame(CLUSTER, (1, 1, 1), (1, 1, 1), &m, &digest),
        independent_snapshot_frame(CLUSTER, (1, 1, 1), (1, 1, 1), &m, &vec![0; 16385]),
    ];
    for frame in cases {
        let spy = rpc_spy(false);
        let mut owner = f.owner(2, spy.clone());
        let result = raw_request(&f, &mut owner, &frame, false).await;
        let closed = owner.close().await;
        assert!(result.is_err() && spy.calls.lock().unwrap().is_empty());
        assert!(closed.is_ok() && reclaimed(&owner));
    }
    let mut too_large = snap;
    too_large.snapshot = vec![0; 16385];
    assert!(peer_wire::encode_snapshot(route(), v, &too_large).is_err());
    // Absolute decoder envelope: even all maximum fields cannot reach 16 KiB.
    let envelope = 8 + 2 + 25 + 1 + 24 + 2 + 4096 + 34 + 2 + 16 * 40 + 32;
    assert_eq!(envelope, 4866);
    assert_eq!(envelope + 55 * 209, 16361);
    assert!(envelope + 56 * 209 > 16384);
}

fn foreign_cluster_snapshot_blob(f: &Fixture, m: &[u8]) -> Vec<u8> {
    use super::super::MembershipBlob;
    let foreign_dir = private_temp();
    let mut foreign = StateStore::open(
        foreign_dir.path(),
        Init {
            cluster: [2; 16],
            first_free: node(3),
        },
    )
    .unwrap();
    foreign
        .apply(
            LogPos {
                term: 1,
                leader: 1,
                index: 0,
            },
            &StoredEntry::Enrollment(Command::Found {
                cluster: [2; 16],
                members: FoundMembers::new([
                    (node(1), f.client.digest()),
                    (node(2), f.server.digest()),
                ])
                .unwrap(),
                proposed_at_ms: 100,
            }),
        )
        .unwrap();
    foreign
        .apply(
            LogPos {
                term: 1,
                leader: 1,
                index: 1,
            },
            &StoredEntry::Membership(MembershipBlob::new(m.to_vec()).unwrap()),
        )
        .unwrap();
    let foreign_blob = foreign.snapshot();
    assert!(StateStore::inspect_snapshot(&foreign_blob, [2; 16]).is_ok());
    foreign_blob
}

#[tokio::test]
async fn rpc_partial_attach_real_bind_failure_releases_temporary_resources() {
    let f = Fixture::new();
    let credentials = Credentials {
        root: f.root.clone(),
        leaf: f.server.cert.clone(),
        key: f.server.private_key(),
        time: Arc::new(pki::FixedTime(1001)),
    };
    let (mut owner, factory) = TransportOwner::pending(CLUSTER, node(2), credentials);
    let before = Arc::strong_count(&f.sm.0);
    // RFC5737 documentation address is not a local interface in this fixture.
    // This passes endpoint syntax, builds real TLS resources, then reaches OS bind.
    let failed = owner.attach(&f.sm, rpc_spy(false), "192.0.2.1:43182").await;
    let temporary_released = Arc::strong_count(&f.sm.0) == before;
    let no_publication = owner.shared.state.lock().unwrap().resources.is_none();
    let closed = owner.close().await;
    assert_eq!(failed, Err(Refusal::Address));
    assert!(temporary_released && no_publication && closed.is_ok() && reclaimed(&owner));
    assert_eq!(factory.shared.strong_count(), 1);
}
