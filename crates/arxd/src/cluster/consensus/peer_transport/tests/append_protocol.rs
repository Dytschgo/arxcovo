#[tokio::test]
async fn actual_tls_half_close_independent_heartbeat_fragmentation_and_exact_entries() {
    for (request, fragmented, independent) in [(heartbeat(), false, true), (entries(), true, false)]
    {
        let f = Fixture::new();
        let spy = Spy::exact(Some(Ok(request
            .entries
            .last()
            .map(|e| e.log_id)
            .or(request.prev_log_id))));
        let mut owner = f.owner(2, spy.clone());
        let bytes = if independent {
            independent_heartbeat()
        } else {
            peer_wire::encode_request(route(), &request).unwrap()
        };
        let reply = raw_request(&f, &mut owner, &bytes, fragmented).await;
        let closed = bounded_close(&mut owner).await;
        let recovered = reclaimed(&owner);
        assert!(closed.is_ok() && recovered);
        let reply = reply.unwrap();
        let (r, result) = peer_wire::decode_reply(&reply).unwrap();
        assert!(r == reverse());
        assert_eq!(
            result,
            Ok(request
                .entries
                .last()
                .map(|e| e.log_id)
                .or(request.prev_log_id))
        );
        assert_eq!(
            spy.calls.lock().unwrap().as_slice(),
            &[peer_wire::encode_request(route(), &request).unwrap()]
        );
    }
}
#[tokio::test]
async fn largest_canonical_membership_request_crosses_send_buffer() {
    let f = Fixture::new();
    let spy = Spy::exact(Some(Ok(Some(log_id(7, 1, 64)))));
    let mut owner = f.owner(2, spy.clone());
    let members = Members::new(
        vec![(1..=16).collect(), (1..=16).collect()],
        (1..=16)
            .map(|n| (n, openraft::BasicNode::new("a".repeat(200))))
            .collect::<BTreeMap<_, _>>(),
    )
    .unwrap();
    let mut request = heartbeat();
    request.prev_log_id = Some(log_id(6, 9, 0));
    request.leader_commit = Some(log_id(7, 1, 64));
    request.entries = (1..=64)
        .map(|index| Entry {
            log_id: log_id(7, 1, index),
            payload: EntryPayload::Membership(members.clone()),
        })
        .collect();
    let bytes = peer_wire::encode_request(route(), &request).unwrap();
    let size = bytes.len();
    let result = raw_request(&f, &mut owner, &bytes, false).await;
    let closed = bounded_close(&mut owner).await;
    let recovered = reclaimed(&owner);
    assert!(closed.is_ok() && recovered);
    assert!(size > 65536);
    assert_eq!(size, 232_688);
    assert_eq!(
        peer_wire::decode_reply(&result.unwrap()).unwrap().1,
        Ok(Some(log_id(7, 1, 64)))
    );
    assert_eq!(spy.count(), 1);
}
#[tokio::test]
async fn typed_client_preserves_success_conflict_and_higher_vote() {
    let mut previous = heartbeat();
    previous.prev_log_id = Some(log_id(6, 9, 8));
    let higher = vote(StoredVote {
        term: 8,
        node: 2,
        committed: true,
    });
    let higher_same_term = vote(StoredVote {
        term: 7,
        node: 2,
        committed: true,
    });
    assert_eq!(
        higher_same_term.partial_cmp(&previous.vote),
        Some(Ordering::Greater)
    );
    for answer in [
        Ok(Some(log_id(6, 9, 8))),
        Err(AppendError::Conflict {
            log_id: log_id(6, 9, 8),
            hint: None,
        }),
        Err(AppendError::HigherVote(higher)),
        Err(AppendError::HigherVote(higher_same_term)),
    ] {
        let f = Fixture::new();
        let spy = Spy::exact(Some(answer.clone()));
        let mut server = f.owner(2, spy.clone());
        let mut client_owner = f.owner(1, Spy::exact(None));
        let address = listening(&mut server).await;
        let mut client = client_owner.loopback_client(2, address);
        let result = timeout(
            OBSERVE,
            client.append_entries(previous.clone(), RPCOption::new(OBSERVE)),
        )
        .await;
        let client_closed = bounded_close(&mut client_owner).await;
        let server_closed = bounded_close(&mut server).await;
        assert!(
            client_closed.is_ok()
                && server_closed.is_ok()
                && reclaimed(&server)
                && reclaimed(&client_owner)
        );
        assert_eq!(result.unwrap().unwrap(), answer);
        assert_eq!(spy.count(), 1);
    }
}

#[tokio::test]
async fn authenticated_request_shape_and_route_refusals_never_dispatch() {
    let mut requests = Vec::new();
    let mut r = heartbeat();
    r.vote.committed = false;
    requests.push(r);
    let mut r = heartbeat();
    r.vote.leader_id.node_id = 2;
    requests.push(r);
    let mut r = entries();
    r.entries.remove(0);
    requests.push(r);
    let mut r = entries();
    r.entries[1].log_id = log_id(7, 1, 3);
    requests.push(r);
    let mut r = entries();
    r.prev_log_id = Some(log_id(6, 8, 0));
    r.entries = vec![Entry {
        log_id: log_id(5, 9, 1),
        payload: EntryPayload::Blank,
    }];
    requests.push(r);
    let mut cases: Vec<Vec<u8>> = requests
        .iter()
        .map(|r| peer_wire::encode_request(route(), r).unwrap())
        .collect();
    for r in [
        peer_wire::Route {
            source: 2,
            ..route()
        },
        peer_wire::Route {
            target: 1,
            ..route()
        },
        peer_wire::Route {
            cluster: [2; 16],
            ..route()
        },
    ] {
        cases.push(peer_wire::encode_request(r, &heartbeat()).unwrap());
    }
    let mut r = heartbeat();
    r.prev_log_id = Some(log_id(1, 1, i64::MAX as u64));
    r.entries = vec![Entry {
        log_id: log_id(2, 1, 0),
        payload: EntryPayload::Blank,
    }];
    cases.push(peer_wire::encode_request(route(), &r).unwrap());
    for bytes in cases {
        let f = Fixture::new();
        let spy = Spy::exact(None);
        let mut owner = f.owner(2, spy.clone());
        let mut rx = events(&owner);
        let result = raw_request(&f, &mut owner, &bytes, false).await;
        let authenticated = observe(&mut rx, Event::Stage(Stage::ServerAuthenticated)).await;
        let closed = bounded_close(&mut owner).await;
        let recovered = reclaimed(&owner);
        assert!(authenticated && closed.is_ok() && recovered);
        assert!(result.is_err());
        assert_eq!(spy.count(), 0);
    }
}
#[tokio::test]
async fn independently_corrupted_headers_bodies_and_clean_truncation_refuse() {
    let baseline = independent_heartbeat();
    let mut cases = Vec::new();
    for (offset, value) in [(4, 1), (5, 3), (5, 2), (6, 1), (60, 2)] {
        let mut bytes = baseline.clone();
        bytes[offset] = value;
        cases.push(bytes);
    }
    let mut bytes = baseline[..44].to_vec();
    bytes[8..12].copy_from_slice(&264_069_u32.to_be_bytes());
    cases.push(bytes);
    let mut bytes = baseline[..44].to_vec();
    bytes[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    cases.push(bytes);
    for length in [1, 43, 44, baseline.len() - 1] {
        cases.push(baseline[..length].to_vec());
    }
    for bytes in cases {
        let f = Fixture::new();
        let spy = Spy::exact(None);
        let mut owner = f.owner(2, spy.clone());
        let result = raw_request(&f, &mut owner, &bytes, false).await;
        let closed = bounded_close(&mut owner).await;
        let recovered = reclaimed(&owner);
        assert!(closed.is_ok() && recovered);
        assert!(result.is_err());
        assert_eq!(spy.count(), 0);
    }
}
#[tokio::test]
async fn extra_request_application_byte_refuses_before_dispatch() {
    let f = Fixture::new();
    let spy = Spy::exact(None);
    let mut owner = f.owner(2, spy.clone());
    let mut bytes = independent_heartbeat();
    bytes.push(0xa5);
    let result = raw_request(&f, &mut owner, &bytes, false).await;
    let closed = bounded_close(&mut owner).await;
    let recovered = reclaimed(&owner);
    assert!(closed.is_ok() && recovered);
    assert_eq!(spy.count(), 0, "extra-byte boundary must precede dispatch");
    assert!(result.is_err());
}
#[tokio::test]
async fn raw_tcp_request_write_close_is_not_authenticated_tls_termination() {
    let f = Fixture::new();
    let spy = Spy::exact(None);
    let mut owner = f.owner(2, spy.clone());
    let address = listening(&mut owner).await;
    let result = timeout(OBSERVE, async {
        let mut stream = connect(f.client_config(&f.client, 2), address).await?;
        stream.write_all(&independent_heartbeat()).await?;
        stream.flush().await?;
        stream.get_mut().0.shutdown().await?;
        read_frame(&mut stream).await
    })
    .await;
    let closed = bounded_close(&mut owner).await;
    let recovered = reclaimed(&owner);
    assert!(closed.is_ok() && recovered);
    assert!(matches!(result, Ok(Err(_))));
    assert_eq!(spy.count(), 0);
}
#[tokio::test]
async fn final_applied_remove_after_authenticated_handshake_prevents_dispatch() {
    let f = Fixture::new();
    let spy = Spy::exact(None);
    let mut owner = f.owner(2, spy.clone());
    let mut rx = events(&owner);
    let hold = gate(&owner, Stage::BeforeDispatch);
    let address = listening(&mut owner).await;
    let config = f.client_config(&f.client, 2);
    let peer = tokio::spawn(async move {
        let mut stream = connect(config, address).await?;
        send_frame(&mut stream, &independent_heartbeat(), false).await?;
        read_frame(&mut stream).await
    });
    let reached = observe(&mut rx, Event::Stage(Stage::BeforeDispatch)).await;
    let removed = if reached { f.remove(1) } else { false };
    release(&owner, Stage::BeforeDispatch, &hold);
    let peer_result = join_peer(peer).await;
    let closed = bounded_close(&mut owner).await;
    let recovered = reclaimed(&owner);
    assert!(reached && removed && closed.is_ok() && recovered);
    assert_eq!(
        spy.count(),
        0,
        "actual applied Remove must be rechecked immediately before dispatch"
    );
    assert!(matches!(peer_result, Some(Ok(Err(_)))));
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_actual_store_mutex_refuses_final_authorization_without_waiting() {
    let f = Fixture::new();
    let spy = Spy::exact(None);
    let mut owner = f.owner(2, spy.clone());
    let mut rx = events(&owner);
    let hold = gate(&owner, Stage::BeforeDispatch);
    let address = listening(&mut owner).await;
    let config = f.client_config(&f.client, 2);
    let peer = tokio::spawn(async move {
        let mut stream = connect(config, address).await?;
        send_frame(&mut stream, &independent_heartbeat(), false).await?;
        read_frame(&mut stream).await
    });
    let reached = observe(&mut rx, Event::Stage(Stage::BeforeDispatch)).await;
    let store = f.sm.clone();
    let (locked_tx, locked_rx) = oneshot::channel();
    let (unlock_tx, unlock_rx) = std::sync::mpsc::channel();
    let locker = std::thread::spawn(move || {
        let _guard = store.0.lock().unwrap();
        let _ = locked_tx.send(());
        let _ = unlock_rx.recv_timeout(OBSERVE);
    });
    let lock_acquired = timeout(OBSERVE, locked_rx).await;
    release(&owner, Stage::BeforeDispatch, &hold);
    let finished = observe(&mut rx, Event::Finished(Some(Refusal::Identity))).await;
    let _ = unlock_tx.send(());
    let locker_joined = locker.join();
    let peer_result = join_peer(peer).await;
    let closed = bounded_close(&mut owner).await;
    let recovered = reclaimed(&owner);
    assert!(
        reached
            && matches!(lock_acquired, Ok(Ok(())))
            && locker_joined.is_ok()
            && finished
            && closed.is_ok()
            && recovered
    );
    assert_eq!(spy.count(), 0);
    assert!(matches!(peer_result, Some(Ok(Err(_)))));
}
#[tokio::test]
async fn poisoned_actual_store_mutex_refuses_final_authorization() {
    let f = Fixture::new();
    let spy = Spy::exact(None);
    let mut owner = f.owner(2, spy.clone());
    let mut rx = events(&owner);
    let hold = gate(&owner, Stage::BeforeDispatch);
    let address = listening(&mut owner).await;
    let config = f.client_config(&f.client, 2);
    let peer = tokio::spawn(async move {
        let mut stream = connect(config, address).await?;
        send_frame(&mut stream, &independent_heartbeat(), false).await?;
        read_frame(&mut stream).await
    });
    let reached = observe(&mut rx, Event::Stage(Stage::BeforeDispatch)).await;
    let store = f.sm.clone();
    let poisoned = std::thread::spawn(move || {
        let _guard = store.0.lock().unwrap();
        panic!("deliberate transport registry poison");
    })
    .join()
    .is_err();
    release(&owner, Stage::BeforeDispatch, &hold);
    let peer_result = join_peer(peer).await;
    let closed = bounded_close(&mut owner).await;
    let recovered = reclaimed(&owner);
    assert!(reached && poisoned && closed.is_ok() && recovered);
    assert_eq!(spy.count(), 0);
    assert!(matches!(peer_result, Some(Ok(Err(_)))));
}

#[tokio::test]
async fn actual_tls_rejects_root_cluster_key_expiry_missing_certificate_and_wrong_target() {
    for case in 0..6 {
        let f = Fixture::new();
        let foreign = Fixture::new();
        let spy = Spy::exact(None);
        let mut owner = f.owner(2, spy.clone());
        let mut rx = events(&owner);
        let address = listening(&mut owner).await;
        let identity = match case {
            0 => Fixture::reissue(&foreign.issuer, CLUSTER, 1, &f.client, 940, 10000),
            1 => Fixture::reissue(&f.issuer, [2; 16], 1, &f.client, 940, 10000),
            2 => Fixture::issue(&f.issuer, CLUSTER, 1, 940, 10000),
            3 => Fixture::reissue(&f.issuer, CLUSTER, 1, &f.client, 800, 1000),
            _ => Fixture::reissue(&f.issuer, CLUSTER, 1, &f.client, 940, 10000),
        };
        let config = if case == 4 {
            let mut config = ClientConfig::builder_with_details(
                Arc::new(rustls::crypto::ring::default_provider()),
                Arc::new(pki::FixedTime(1001)),
            )
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(f.verifier().client(node(2)))
            .with_no_client_auth();
            config.enable_sni = false;
            config.resumption = rustls::client::Resumption::disabled();
            Arc::new(config)
        } else if case == 5 {
            f.client_config(&f.client, 1)
        } else {
            f.client_config(&identity, 2)
        };
        let exchanged = timeout(OBSERVE, async {
            let mut stream = connect(config, address).await?;
            send_frame(&mut stream, &independent_heartbeat(), false).await?;
            read_frame(&mut stream).await
        })
        .await;
        let finished = observe(&mut rx, Event::Finished(Some(Refusal::Tls))).await;
        let closed = bounded_close(&mut owner).await;
        let recovered = reclaimed(&owner);
        assert!(closed.is_ok() && recovered);
        assert!(matches!(exchanged, Ok(Err(_))));
        assert_eq!(spy.count(), 0);
        // A wrong expected server may close the socket before the server completes its own handshake.
        assert!(finished || case == 5);
    }
}
#[tokio::test]
async fn configured_local_source_certificate_mismatch_refuses_at_authenticated_receiver() {
    let f = Fixture::new();
    let spy = Spy::exact(None);
    let mut server = f.owner(2, spy.clone());
    let mut sender = f.owner_with(1, &f.server, Spy::exact(None));
    let mut rx = events(&server);
    let address = listening(&mut server).await;
    let result = sender
        .loopback_client(2, address)
        .append_entries(heartbeat(), RPCOption::new(OBSERVE))
        .await;
    let authenticated = observe(&mut rx, Event::Stage(Stage::ServerAuthenticated)).await;
    let sender_closed = bounded_close(&mut sender).await;
    let server_closed = bounded_close(&mut server).await;
    assert!(
        authenticated
            && sender_closed.is_ok()
            && server_closed.is_ok()
            && reclaimed(&sender)
            && reclaimed(&server)
    );
    assert!(result.is_err());
    assert_eq!(spy.count(), 0);
}
#[derive(Clone, Copy)]
enum ReplyEnd {
    Clean,
    Extra,
    Missing,
    Raw,
    ShortHeader,
    ShortBody,
}
async fn adversarial_reply(
    request: AppendEntriesRequest<Arx>,
    answer: AppendResult<Arx>,
    reply_route: peer_wire::Route,
    end: ReplyEnd,
) -> (bool, bool, bool) {
    let f = Fixture::new();
    let mut owner = f.owner(1, Spy::exact(None));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let config = f.server_config(&f.server);
    let (release_tx, release_rx) = oneshot::channel();
    let peer = tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        let mut stream = TlsAcceptor::from(config)
            .accept_with(socket, |c| c.set_buffer_limit(Some(65536)))
            .await?;
        let bytes = read_frame(&mut stream).await?;
        clean_eof(&mut stream).await?;
        let decoded = peer_wire::decode_request(&bytes)
            .map_err(|_| io::Error::other("test request decode"))?;
        let mut frame = peer_wire::encode_reply(reply_route, &answer)
            .map_err(|_| io::Error::other("test reply encode"))?;
        match end {
            ReplyEnd::Clean => send_frame(&mut stream, &frame, false).await?,
            ReplyEnd::Extra => {
                frame.push(0xa5);
                send_frame(&mut stream, &frame, false).await?;
            }
            ReplyEnd::Missing => {
                stream.write_all(&frame).await?;
                stream.flush().await?;
                let _ = release_rx.await;
            }
            ReplyEnd::Raw => {
                stream.write_all(&frame).await?;
                stream.flush().await?;
                stream.get_mut().0.shutdown().await?;
            }
            ReplyEnd::ShortHeader => {
                send_frame(&mut stream, &frame[..43], false).await?;
            }
            ReplyEnd::ShortBody => {
                send_frame(&mut stream, &frame[..frame.len() - 1], false).await?;
            }
        }
        Ok::<_, io::Error>(decoded.1.vote.committed)
    });
    let option = RPCOption::new(if matches!(end, ReplyEnd::Missing) {
        Duration::from_millis(400)
    } else {
        OBSERVE
    });
    let result = timeout(
        OBSERVE,
        owner
            .loopback_client(2, address)
            .append_entries(request, option),
    )
    .await;
    let _ = release_tx.send(());
    let peer_result = join_peer(peer).await;
    let closed = bounded_close(&mut owner).await;
    let recovered = reclaimed(&owner);
    (
        matches!(result, Ok(Err(_))),
        matches!(peer_result, Some(Ok(Ok(true)))),
        closed.is_ok() && recovered,
    )
}
#[tokio::test]
async fn sender_rejects_forged_reply_routes_and_unsent_full_acknowledgments() {
    let request = entries();
    let correct = Ok(Some(log_id(7, 1, 1)));
    for r in [
        peer_wire::Route {
            source: 1,
            ..reverse()
        },
        peer_wire::Route {
            target: 2,
            ..reverse()
        },
        peer_wire::Route {
            cluster: [2; 16],
            ..reverse()
        },
    ] {
        let (refused, observed, closed) =
            adversarial_reply(request.clone(), correct.clone(), r, ReplyEnd::Clean).await;
        assert!(refused && observed && closed);
    }
    for answer in [
        Ok(None),
        Ok(Some(log_id(7, 1, 2))),
        Ok(Some(log_id(6, 1, 1))),
        Ok(Some(log_id(7, 2, 1))),
        Err(AppendError::Conflict {
            log_id: log_id(2, 9, 0),
            hint: None,
        }),
        Err(AppendError::HigherVote(request.vote)),
        Err(AppendError::HigherVote(vote(StoredVote {
            term: 6,
            node: 2,
            committed: true,
        }))),
    ] {
        let (refused, observed, closed) =
            adversarial_reply(request.clone(), answer, reverse(), ReplyEnd::Clean).await;
        assert!(refused && observed && closed);
    }
    let mut request = heartbeat();
    request.prev_log_id = Some(log_id(6, 9, 3));
    let (refused, observed, closed) = adversarial_reply(
        request,
        Err(AppendError::Conflict {
            log_id: log_id(6, 9, 4),
            hint: None,
        }),
        reverse(),
        ReplyEnd::Clean,
    )
    .await;
    assert!(refused && observed && closed);
}
#[tokio::test]
async fn sender_requires_authenticated_clean_reply_end_even_after_valid_success() {
    for end in [
        ReplyEnd::Extra,
        ReplyEnd::Missing,
        ReplyEnd::Raw,
        ReplyEnd::ShortHeader,
        ReplyEnd::ShortBody,
    ] {
        let (refused, observed, closed) =
            adversarial_reply(heartbeat(), Ok(None), reverse(), end).await;
        assert!(
            refused && observed && closed,
            "a received success frame alone cannot complete the exchange"
        );
    }
}

#[tokio::test]
async fn configured_receiver_target_mismatch_refuses_after_real_authentication() {
    let f = Fixture::new();
    let spy = Spy::exact(None);
    let mut owner = f.owner_with(3, &f.server, spy.clone());
    let mut rx = events(&owner);
    let result = raw_request(&f, &mut owner, &independent_heartbeat(), false).await;
    let authenticated = observe(&mut rx, Event::Stage(Stage::ServerAuthenticated)).await;
    let closed = bounded_close(&mut owner).await;
    assert!(authenticated && result.is_err() && closed.is_ok() && reclaimed(&owner));
    assert_eq!(spy.count(), 0);
}

#[tokio::test]
async fn receiver_refuses_unavailable_and_unrelated_dispatcher_results() {
    for answer in [
        None,
        Some(Ok(Some(log_id(7, 1, 9)))),
        Some(Err(AppendError::Conflict {
            log_id: log_id(1, 1, 0),
            hint: None,
        })),
        Some(Err(AppendError::HigherVote(heartbeat().vote))),
    ] {
        let f = Fixture::new();
        let spy = if answer.is_none() {
            Arc::new(Spy {
                calls: Mutex::new(vec![]),
                answer: Mutex::new(None),
                unavailable: true,
                panic: false,
                entered: Mutex::new(None),
                gate: None,
            })
        } else {
            Spy::exact(answer)
        };
        let mut owner = f.owner(2, spy.clone());
        let result = raw_request(&f, &mut owner, &independent_heartbeat(), false).await;
        let closed = bounded_close(&mut owner).await;
        assert!(result.is_err() && closed.is_ok() && reclaimed(&owner));
        assert_eq!(spy.count(), 1);
    }
}
#[tokio::test]
async fn sender_reauthorizes_actual_server_after_reply_before_returning_any_outcome() {
    let f = Fixture::new();
    let spy = Spy::exact(Some(Ok(None)));
    let mut server = f.owner(2, spy.clone());
    let address = listening(&mut server).await;
    let mut owner = f.owner(1, Spy::exact(None));
    let mut rx = events(&owner);
    let hold = gate(&owner, Stage::ReplyRead);
    let mut client = owner.loopback_client(2, address);
    let caller = tokio::spawn(async move {
        client
            .append_entries(heartbeat(), RPCOption::new(OBSERVE))
            .await
    });
    let reached = observe(&mut rx, Event::Stage(Stage::ReplyRead)).await;
    let removed = if reached { f.remove(2) } else { false };
    release(&owner, Stage::ReplyRead, &hold);
    let result = join_peer(caller).await;
    let closed = bounded_close(&mut owner).await;
    let server_closed = bounded_close(&mut server).await;
    assert!(
        reached
            && removed
            && matches!(result, Some(Ok(Err(_))))
            && closed.is_ok()
            && server_closed.is_ok()
            && reclaimed(&owner)
            && reclaimed(&server)
    );
    assert_eq!(spy.count(), 1);
}
