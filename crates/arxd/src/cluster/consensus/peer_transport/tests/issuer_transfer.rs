#[tokio::test(flavor = "current_thread")]
async fn issuer_channel_uses_mutual_tls13_exporters_bound_to_session_and_challenge() {
    use crate::cluster::consensus::issuer_transfer::Claim;
    let f = Fixture::new();
    let server = f.server_config(&f.server);
    let client = f.client_config(&f.client, 2);
    let claim = Claim {
        cluster: CLUSTER,
        root: crate::cluster::pki::ca::fingerprint_of(f.root.as_ref()),
        sender: (node(1), *f.client.digest().as_bytes()),
        receiver: (node(2), *f.server.digest().as_bytes()),
        epoch: log_id(7, 1, 6).leader_id,
        membership: LogPos {
            term: 6,
            leader: 1,
            index: 5,
        },
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut previous = None;
    for _ in 0..2 {
        let (from_client, from_server) = tokio::join!(
            async {
                let stream = connect(client.clone(), address).await.unwrap();
                let connection = stream.get_ref().1;
                assert_eq!(
                    connection.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_3)
                );
                assert_eq!(
                    connection.handshake_kind(),
                    Some(rustls::HandshakeKind::Full)
                );
                let (cluster, peer, key) = AuthenticatedPeer::from_client(connection)
                    .unwrap()
                    .authenticated_identity()
                    .unwrap();
                assert!(cluster == CLUSTER && (peer, *key.as_bytes()) == claim.receiver);
                std::array::from_fn::<_, 2, _>(|i| {
                    let byte = u8::try_from(i).unwrap();
                    connection
                        .export_keying_material(
                            [0; 32],
                            ISSUER_EXPORTER_LABEL,
                            Some(&claim.transcript(&[byte; 32])),
                        )
                        .unwrap()
                })
            },
            async {
                let (socket, _) = listener.accept().await.unwrap();
                let stream = TlsAcceptor::from(server.clone())
                    .accept(socket)
                    .await
                    .unwrap();
                let connection = stream.get_ref().1;
                assert_eq!(
                    connection.handshake_kind(),
                    Some(rustls::HandshakeKind::Full)
                );
                let (cluster, peer, key) = AuthenticatedPeer::from_server(connection)
                    .unwrap()
                    .authenticated_identity()
                    .unwrap();
                assert!(cluster == CLUSTER && (peer, *key.as_bytes()) == claim.sender);
                std::array::from_fn::<_, 2, _>(|i| {
                    let byte = u8::try_from(i).unwrap();
                    connection
                        .export_keying_material(
                            [0; 32],
                            ISSUER_EXPORTER_LABEL,
                            Some(&claim.transcript(&[byte; 32])),
                        )
                        .unwrap()
                })
            }
        );
        assert!(from_client == from_server);
        assert!(from_client[0] != from_client[1]);
        assert!(previous != Some(from_client));
        previous = Some(from_client);
    }
}

mod issuer_refusals {
    use super::*;
    use crate::cluster::{
        consensus::issuer_transfer::{Claim, Offer},
        pki::custody::voter_transfer::{self as custody, Completion, Wipe},
    };
    use control::issuer as wire;
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        path::PathBuf,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    #[derive(Clone)]
    struct Seal {
        peers: Arc<Fixture>,
        packages: Arc<AtomicUsize>,
    }

    impl issuer_channel::Sender for Seal {
        async fn seal<'a>(
            &'a self,
            _: Offer,
            key: &'a [u8; 32],
            transcript: &'a [u8],
            _: Instant,
        ) -> Result<Vec<u8>, Refusal> {
            self.packages.fetch_add(1, Ordering::SeqCst);
            custody::fixture_seal(
                key,
                transcript,
                self.peers.root.as_ref(),
                self.peers.issuer.key(),
            )
            .map_err(|_| Refusal::Identity)
        }
    }

    struct Receiver {
        peers: Arc<Fixture>,
        offer: Offer,
        file: PathBuf,
        revoke_before_readback: AtomicBool,
        completed: Mutex<Completion<()>>,
        writes: AtomicUsize,
    }

    impl issuer_channel::Receiver for Receiver {
        fn check(
            &self,
            claim: Claim,
            sender: AuthenticatedPeer,
            _: Instant,
        ) -> issuer_channel::ReceiveFuture<'_, Offer> {
            Box::pin(async move { self.check(claim, sender) })
        }

        fn install<'a>(
            &'a self,
            claim: Claim,
            sender: AuthenticatedPeer,
            channel: (&'a [u8; 32], &'a [u8], Vec<u8>),
            _: Instant,
        ) -> issuer_channel::ReceiveFuture<'a, ()> {
            Box::pin(async move { self.install(claim, sender, channel) })
        }
    }

    impl Receiver {
        fn check(&self, claim: Claim, _: AuthenticatedPeer) -> Result<Offer, Refusal> {
            if self.offer.claim != claim {
                return Err(Refusal::Identity);
            }
            self.peers
                .sm
                .0
                .lock()
                .unwrap()
                .state()
                .authorize_peer(CLUSTER, claim.receiver.0, self.peers.server.digest())
                .map_err(|_| Refusal::Identity)?;
            Ok(self.offer)
        }

        fn install(
            &self,
            claim: Claim,
            sender: AuthenticatedPeer,
            (key, transcript, package): (&[u8; 32], &[u8], Vec<u8>),
        ) -> Result<(), Refusal> {
            self.check(claim, sender)?;
            let mut completion = self.completed.lock().unwrap();
            completion.available().map_err(|_| Refusal::Identity)?;
            custody::fixture_authenticate(
                key,
                transcript,
                package.clone(),
                self.peers.root.as_ref(),
            )
            .map_err(|_| Refusal::Identity)?;
            completion.spend().map_err(|_| Refusal::Identity)?;
            if self.revoke_before_readback.swap(false, Ordering::SeqCst) {
                assert!(self.peers.remove(claim.receiver.0.get()));
            }
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&self.file)
                .map_err(|_| Refusal::Dispatch)?;
            output.write_all(&package).map_err(|_| Refusal::Dispatch)?;
            output.sync_all().map_err(|_| Refusal::Dispatch)?;
            assert!(fs::read(&self.file).unwrap() == package);
            self.writes.fetch_add(1, Ordering::SeqCst);
            completion
                .confirm((), || {
                    self.check(claim, sender)
                        .map(|_| ())
                        .map_err(|_| crate::cluster::pki::custody::Error::Ownership)
                })
                .map_err(|_| Refusal::Identity)
        }
    }

    struct TransferFixture {
        outbound: TransportOwner,
        inbound: TransportOwner,
        sender: Seal,
        receiver: Arc<Receiver>,
    }

    impl TransferFixture {
        async fn new() -> Self {
            let peers = Arc::new(Fixture::new());
            let outbound = peers.owner(1, Spy::exact(None));
            let mut inbound = peers.owner(2, Spy::exact(None));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let position = LogPos {
                term: 6,
                leader: 1,
                index: 5,
            };
            let offer = Offer {
                claim: Claim {
                    cluster: CLUSTER,
                    root: crate::cluster::pki::ca::fingerprint_of(peers.root.as_ref()),
                    sender: (node(1), *peers.client.digest().as_bytes()),
                    receiver: (node(2), *peers.server.digest().as_bytes()),
                    epoch: log_id(7, 1, 6).leader_id,
                    membership: position,
                },
                sender_address: address,
                receiver_address: address,
            };
            let receiver = Arc::new(Receiver {
                offer,
                file: peers.dir.path().join("wire-install"),
                peers: peers.clone(),
                revoke_before_readback: AtomicBool::new(false),
                completed: Mutex::default(),
                writes: AtomicUsize::new(0),
            });
            inbound.shared.state.lock().unwrap().voter_receiver = Some(receiver.clone());
            inbound.listen_on(listener).unwrap();
            Self {
                outbound,
                inbound,
                sender: Seal {
                    peers,
                    packages: Arc::default(),
                },
                receiver,
            }
        }

        async fn connect(&self) -> tokio_rustls::client::TlsStream<TcpStream> {
            let peers = &self.sender.peers;
            connect(
                peers.client_config(&peers.client, 2),
                self.receiver.offer.receiver_address,
            )
            .await
            .unwrap()
        }

        async fn send(&self) -> TransferOutcome {
            self.outbound
                .send_issuer_transfer(self.sender.clone(), self.receiver.offer)
                .unwrap()
                .outcome()
                .await
        }

        async fn close(mut self) {
            self.outbound.close().await.unwrap();
            self.inbound.close().await.unwrap();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn issuer_transfer_revocation_before_unwrap_and_during_install_never_confirms() {
        let fixture = TransferFixture::new().await;
        let mut client = fixture.connect().await;
        assert!(fixture.sender.peers.remove(2));
        wire::hello(&mut client, fixture.receiver.offer.claim)
            .await
            .unwrap();
        assert!(
            timeout(OBSERVE, wire::read_challenge(&mut client))
                .await
                .unwrap()
                .is_err()
        );
        assert!(!fixture.receiver.file.exists());
        assert!(fixture.receiver.completed.lock().unwrap().get().is_err());
        drop(client);
        fixture.close().await;

        let fixture = TransferFixture::new().await;
        fixture
            .receiver
            .revoke_before_readback
            .store(true, Ordering::SeqCst);
        assert_eq!(fixture.send().await, TransferOutcome::Unknown);
        assert_eq!(fixture.receiver.writes.load(Ordering::SeqCst), 1);
        assert!(fixture.receiver.file.is_file());
        {
            let mut completion = fixture.receiver.completed.lock().unwrap();
            assert!(completion.get().is_err());
            assert!(completion.available().is_err());
            assert!(completion.confirm((), || Ok(())).is_err());
        }
        fixture.close().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn issuer_transfer_refuses_sealed_package_replayed_on_another_tls_session() {
        let fixture = TransferFixture::new().await;
        let claim = fixture.receiver.offer.claim;
        let mut original = fixture.connect().await;
        wire::hello(&mut original, claim).await.unwrap();
        let challenge = timeout(OBSERVE, wire::read_challenge(&mut original))
            .await
            .unwrap()
            .unwrap();
        let transcript = claim.transcript(&challenge);
        let mut key = Wipe([0; 32]);
        original
            .get_ref()
            .1
            .export_keying_material(&mut key.0[..], ISSUER_EXPORTER_LABEL, Some(&transcript))
            .unwrap();
        let package = custody::fixture_seal(
            &key.0,
            &transcript,
            fixture.sender.peers.root.as_ref(),
            fixture.sender.peers.issuer.key(),
        )
        .unwrap();
        drop(key);
        original.shutdown().await.unwrap();
        drop(original);

        let mut replay = fixture.connect().await;
        wire::hello(&mut replay, claim).await.unwrap();
        let new_challenge = timeout(OBSERVE, wire::read_challenge(&mut replay))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(new_challenge, challenge);
        wire::sealed(&mut replay, &package).await.unwrap();
        assert!(
            timeout(
                OBSERVE,
                wire::read_acknowledgement(&mut replay, &new_challenge)
            )
            .await
            .unwrap()
            .is_err()
        );
        assert_eq!(fixture.receiver.writes.load(Ordering::SeqCst), 0);
        assert!(!fixture.receiver.file.exists());
        assert_eq!(fixture.send().await, TransferOutcome::Installed);
        assert_eq!(fixture.receiver.writes.load(Ordering::SeqCst), 1);
        fixture.close().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn issuer_transfer_lost_acknowledgement_is_unknown_and_single_install() {
        let fixture = TransferFixture::new().await;
        fixture
            .inbound
            .shared
            .hooks
            .drop_issuer_ack
            .store(true, Ordering::SeqCst);
        assert_eq!(fixture.send().await, TransferOutcome::Unknown);
        assert!(fixture.receiver.completed.lock().unwrap().get().is_ok());
        let envelope = fs::read(&fixture.receiver.file).unwrap();
        assert!(matches!(
            fixture
                .outbound
                .send_issuer_transfer(fixture.sender.clone(), fixture.receiver.offer),
            Err(Refusal::Identity),
        ));
        assert_eq!(fixture.sender.packages.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.receiver.writes.load(Ordering::SeqCst), 1);
        assert!(fs::read(&fixture.receiver.file).unwrap() == envelope);
        fixture.close().await;
    }

    #[cfg(target_os = "linux")]
    mod production_receiver {
        use super::*;
        use crate::cluster::{
            consensus::{
                BasicNode,
                bound_start::Job,
                checked_clock::{CheckedClock, HostClock},
                encode,
                membership_observation::Sample,
            },
            enrollment::durable_join::PublishedJoin,
            issuance_publication as publication,
            join_receipt::{ExpectedIdentity, Origin},
            pki::{ca::ClusterCa, csr::ProvenCsr, custody::LearnerCustody},
            startup_plan::{Owner, tests::Layout},
        };
        use custody::ReceiveStage::{self, *};
        use std::{net::UdpSocket, os::unix::fs::PermissionsExt, sync::TryLockError};

        const ORIGINAL: LogPos = LogPos {
            term: 1,
            leader: 1,
            index: 1,
        };
        const PROMOTED: LogPos = LogPos {
            term: 1,
            leader: 1,
            index: 2,
        };

        fn promoted_store(
            folder: &std::path::Path,
            bindings: [(NodeId, KeyDigest); 3],
            address: SocketAddr,
            fail_writes: bool,
        ) -> (SmAdapter, Members) {
            let init = Init {
                cluster: CLUSTER,
                first_free: node(5),
            };
            let mut store = StateStore::open(folder, init).unwrap();
            let seed = StoredEntry::Enrollment(Command::Found {
                cluster: CLUSTER,
                members: FoundMembers::new(bindings).unwrap(),
                proposed_at_ms: 100,
            });
            assert!(matches!(
                store.apply(
                    LogPos {
                        index: 0,
                        ..ORIGINAL
                    },
                    &seed
                ),
                Ok(Some(Outcome::Founded { replay: false }))
            ));
            store.apply(ORIGINAL, &StoredEntry::Blank).unwrap();
            let voters = bindings.map(|(node, _)| node.get());
            let members = Members::new(
                vec![voters.into()],
                voters
                    .map(|node| (node, BasicNode::new(address.to_string())))
                    .into_iter()
                    .collect::<BTreeMap<_, _>>(),
            )
            .unwrap();
            store
                .apply(
                    PROMOTED,
                    &StoredEntry::Membership(encode(&members).unwrap()),
                )
                .unwrap();
            if fail_writes {
                // Reopen the same image with a real SQL write failure armed.
                drop(store);
                let db = rusqlite::Connection::open(folder.join("cluster-state.sqlite3")).unwrap();
                db.execute_batch("CREATE TRIGGER fail_issuer_write BEFORE UPDATE ON sm BEGIN SELECT RAISE(FAIL,'fixture'); END;").unwrap();
                drop(db);
                store = StateStore::open(folder, init).unwrap();
            }
            (SmAdapter(Arc::new(Mutex::new(store))), members)
        }

        async fn run(stop: Option<ReceiveStage>, expected_stages: &[ReceiveStage]) {
            run_with(stop, expected_stages, false).await;
        }

        #[expect(
            clippy::too_many_lines,
            reason = "The receiver, transport, and custody fixtures stay in the same scope through the staged revocation and final proof checks"
        )]
        async fn run_with(
            stop: Option<ReceiveStage>,
            expected_stages: &[ReceiveStage],
            fail_before_final_proof: bool,
        ) {
            let route = UdpSocket::bind("0.0.0.0:0").unwrap();
            route.connect("192.0.2.1:9").unwrap(); // Select a local interface without sending data.
            let ip = route.local_addr().unwrap().ip();
            let listener = TcpListener::bind((ip, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            assert!(control::qualified(address));

            let receiver = Layout::new();
            let mut plan = receiver.plan("join");
            plan.peer = address.to_string();
            plan.enrollment = SocketAddr::new(ip, 7002).to_string();
            let mut owner = Owner::acquire(plan).unwrap();
            let [wrap, staging] = ["wrap", "staging"].map(|name| {
                let path = receiver.root.path().join(name);
                fs::create_dir(&path).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
                path
            });
            let clock = Arc::new(HostClock::new(0));
            let now = clock.sample_ms().unwrap();
            let ca = ClusterCa::ephemeral(CLUSTER, now);
            let root = ca.cert_der();
            let issuer = Issuer::from_ca_cert_der(
                &CertificateDer::from(root),
                KeyPair::try_from(custody::Wipe(ca.private_marker()).0.as_slice()).unwrap(),
            )
            .unwrap();
            let unix_seconds = now / 1000;
            let seconds = i64::try_from(unix_seconds).unwrap();
            let client = Fixture::issue(&issuer, CLUSTER, 1, seconds - 60, seconds + 3600);
            let mut learner = LearnerCustody::create(&owner, &wrap, &staging).unwrap();
            let csr = ProvenCsr::parse(&learner.seal(CLUSTER, ca.fingerprint()).unwrap()).unwrap();
            let ticket = crate::cluster::consensus::issue::test_ticket(csr.digest());
            let target = ticket.node();
            let leaf = ca.sign_leaf(&ticket, &csr, now).unwrap();
            let expected = ExpectedIdentity {
                cluster: CLUSTER,
                node: target,
                key: csr.digest(),
                ca: ca.fingerprint(),
                origin: Origin::Redeem {
                    term: ORIGINAL.term,
                    leader: ORIGINAL.leader,
                    index: ORIGINAL.index,
                    anchors: vec![(1, *client.digest().as_bytes())],
                },
            };
            publication::reserve(&mut owner).unwrap();
            publication::store(
                &mut owner,
                Some(&expected),
                learner.installation(),
                root,
                &leaf,
                &learner.member().unwrap(),
                Some(now),
            )
            .unwrap();
            let applied = private_temp();
            let (sm, members) = promoted_store(
                applied.path(),
                [
                    (node(1), client.digest()),
                    (node(3), KeyDigest::of_spki(&[3]).unwrap()),
                    (target, csr.digest()),
                ],
                address,
                fail_before_final_proof,
            );
            let epoch = log_id(2, 1, PROMOTED.index + 1).leader_id;
            let sample = Sample::issuer_fixture(epoch, id(PROMOTED), members.clone());
            let events = Arc::new(Mutex::new(Vec::new()));
            let envelope = receiver.root.path().join("voter-custody/ca-key");
            learner.observe_voter_receive({
                let sm = sm.clone();
                let events = events.clone();
                let envelope = envelope.clone();
                move |stage| {
                    events.lock().unwrap().push(stage);
                    if matches!(stage, ChannelOpen | ReadbackOpen | Confirmed) {
                        assert!(matches!(sm.0.try_lock(), Err(TryLockError::WouldBlock)));
                        return;
                    }
                    let mut store =
                        sm.0.try_lock()
                            .expect("apply can proceed at a disk boundary");
                    assert_eq!(envelope.is_file(), stage == BeforeReadback);
                    if Some(stage) == stop {
                        assert!(matches!(
                            store.apply(
                                LogPos {
                                    term: 2,
                                    index: PROMOTED.index + 1,
                                    ..PROMOTED
                                },
                                &StoredEntry::Enrollment(Command::Remove {
                                    cluster: CLUSTER,
                                    node: target,
                                    proposed_at_ms: 101,
                                }),
                            ),
                            Ok(Some(Outcome::Removed { replay: false }))
                        ));
                    }
                }
            });
            let (job, credentials, gate) = Job::issuer_receiver_fixture(
                PublishedJoin {
                    owner,
                    custody: learner,
                    expected,
                    leaf,
                    time: Arc::new(pki::FixedTime(unix_seconds)),
                },
                &sm,
                sample,
                clock,
            );
            let claim = Claim {
                cluster: CLUSTER,
                root: ca.fingerprint(),
                sender: (node(1), *client.digest().as_bytes()),
                receiver: (target, *csr.digest().as_bytes()),
                membership: PROMOTED,
                epoch,
            };
            let client_config = verify::client_config(
                verify::PeerVerifier::new(
                    credentials.root.clone(),
                    CLUSTER,
                    peer_registry::registry(&sm),
                )
                .unwrap()
                .client(target),
                client.cert.clone(),
                client.private_key(),
                credentials.time.clone(),
            )
            .unwrap();
            let dispatch = Spy::exact(None);
            let (mut transport, _) = TransportOwner::pending_founder(CLUSTER, target);
            let resources = make_resources_for_learner(
                CLUSTER,
                target,
                &sm,
                credentials,
                dispatch.clone(),
                Some(gate),
            )
            .unwrap();
            transport.publish(&sm, resources, listener).unwrap();
            transport.receive_issuer_transfer(job).unwrap();

            let mut stream = timeout(OBSERVE, connect(Arc::new(client_config), address))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                stream.get_ref().1.handshake_kind(),
                Some(rustls::HandshakeKind::Full)
            );
            assert_eq!(
                stream.get_ref().1.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            wire::hello(&mut stream, claim).await.unwrap();
            let challenge = timeout(OBSERVE, wire::read_challenge(&mut stream))
                .await
                .unwrap()
                .unwrap();
            let transcript = claim.transcript(&challenge);
            let mut key = Wipe([0; 32]);
            stream
                .get_ref()
                .1
                .export_keying_material(&mut key.0[..], ISSUER_EXPORTER_LABEL, Some(&transcript))
                .unwrap();
            let sealed = custody::fixture_seal(&key.0, &transcript, root, issuer.key()).unwrap();
            wire::sealed(&mut stream, &sealed).await.unwrap();
            let ack = timeout(OBSERVE, wire::read_acknowledgement(&mut stream, &challenge))
                .await
                .unwrap();
            assert_eq!(ack.is_ok(), stop.is_none());
            drop(stream);
            transport.close().await.unwrap();
            assert_eq!(dispatch.count(), 0);
            assert_eq!(*events.lock().unwrap(), expected_stages);
            assert_eq!(envelope.exists(), stop != Some(BeforeUnwrap));
            assert_eq!(
                envelope.with_file_name("reservation").exists(),
                stop != Some(BeforeUnwrap)
            );
            let survivor = log_id(3, target.get(), PROMOTED.index + 2).leader_id;
            let survivor = (
                Sample::issuer_fixture(survivor, id(PROMOTED), members),
                survivor,
            );
            if !fail_before_final_proof {
                job.assert_fixture_custody(root, stop.is_none().then_some(PROMOTED), survivor);
                return;
            }
            let store = sm.clone();
            job.assert_poisoned_final_proof_refuses(
                root,
                survivor,
                Arc::new(move || {
                    let mut store = store
                        .0
                        .try_lock()
                        .expect("the final proof has not acquired the store");
                    let old = store.snapshot();
                    assert_eq!(
                        store.apply(
                            LogPos {
                                index: PROMOTED.index + 1,
                                ..PROMOTED
                            },
                            &StoredEntry::Blank
                        ),
                        Err(crate::cluster::state_store::StoreError::Sql)
                    );
                    assert!(store.is_poisoned());
                    assert_eq!(old, store.snapshot());
                }),
            );
        }

        #[tokio::test(flavor = "current_thread")]
        async fn applied_revocation_before_channel_open_refuses_production_receiver() {
            run(Some(BeforeUnwrap), &[BeforeUnwrap]).await;
        }

        #[tokio::test(flavor = "current_thread")]
        async fn applied_revocation_before_readback_refuses_production_receiver() {
            run(
                Some(BeforeReadback),
                &[BeforeUnwrap, ChannelOpen, BeforeReadback],
            )
            .await;
        }

        #[tokio::test(flavor = "current_thread")]
        async fn persistence_failure_before_final_proof_refuses_promoted_readiness() {
            run_with(
                None,
                &[
                    BeforeUnwrap,
                    ChannelOpen,
                    BeforeReadback,
                    ReadbackOpen,
                    Confirmed,
                ],
                true,
            )
            .await;
        }

        #[tokio::test(flavor = "current_thread")]
        async fn production_receiver_holds_apply_guard_through_confirmation() {
            run(
                None,
                &[
                    BeforeUnwrap,
                    ChannelOpen,
                    BeforeReadback,
                    ReadbackOpen,
                    Confirmed,
                ],
            )
            .await;
        }
        use crate::cluster::{
            consensus::startup_recovery,
            restart_history::{TestFault, tests as history_fixture},
            startup_plan::Mode,
        };

        #[derive(Clone)]
        struct HistorySender {
            ca: Arc<ClusterCa>,
            sealed: Arc<AtomicUsize>,
        }

        impl issuer_channel::Sender for HistorySender {
            async fn seal<'a>(
                &'a self,
                _: Offer,
                key: &'a [u8; 32],
                transcript: &'a [u8],
                _: Instant,
            ) -> Result<Vec<u8>, Refusal> {
                self.sealed.fetch_add(1, Ordering::SeqCst);
                let private = Wipe(self.ca.private_marker());
                let keypair =
                    KeyPair::try_from(private.0.as_slice()).map_err(|_| Refusal::Identity)?;
                custody::fixture_seal(key, transcript, self.ca.cert_der(), &keypair)
                    .map_err(|_| Refusal::Identity)
            }
        }

        #[expect(
            clippy::too_many_lines,
            reason = "The child keeps the live history, transports, and disk fault observations together until the subprocess exits"
        )]
        async fn history_receiver_child(base: &std::path::Path, case: &str) {
            // The connection is to this process's own listener. Use the
            // host-local private address so the unchanged production route
            // check also authorizes the sender.
            let route = UdpSocket::bind("0.0.0.0:0").unwrap();
            route.connect("192.0.2.1:9").unwrap();
            let ip = route.local_addr().unwrap().ip();
            let listener = TcpListener::bind((ip, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            assert!(control::qualified(address));
            let enrollment = SocketAddr::new(ip, if address.port() == 7002 { 7003 } else { 7002 });
            let mut plan = history_fixture::plan(base, Mode::Join);
            plan.peer = address.to_string();
            plan.enrollment = enrollment.to_string();
            fs::write(&plan.config, format!("{address}\n{enrollment}\n")).unwrap();
            let wrap = history_fixture::private_dir(base, "wrap");
            let stage = history_fixture::private_dir(base, "custody");
            history_fixture::private_dir(base, "history");
            let mut owner = Owner::acquire(plan).unwrap();
            let mut slot = history_fixture::slot(base)
                .check_fresh(&owner, &wrap, &stage)
                .unwrap();
            let clock = Arc::new(HostClock::new(0));
            let now = clock.sample_ms().unwrap();
            let ca = Arc::new(ClusterCa::ephemeral(CLUSTER, now));
            let root = ca.cert_der();
            let ca_key = Wipe(ca.private_marker());
            let issuer = Issuer::from_ca_cert_der(
                &CertificateDer::from(root),
                KeyPair::try_from(ca_key.0.as_slice()).unwrap(),
            )
            .unwrap();
            let unix_seconds = now / 1000;
            let seconds = i64::try_from(unix_seconds).unwrap();
            let client = Fixture::issue(&issuer, CLUSTER, 1, seconds - 60, seconds + 3600);
            let mut learner = LearnerCustody::create(&owner, &wrap, &stage).unwrap();
            let csr = ProvenCsr::parse(&learner.seal(CLUSTER, ca.fingerprint()).unwrap()).unwrap();
            slot.bind(learner.history_auth()).unwrap();
            let ticket = crate::cluster::consensus::issue::test_ticket(csr.digest());
            let target = ticket.node();
            let leaf = ca.sign_leaf(&ticket, &csr, now).unwrap();
            let expected = ExpectedIdentity {
                cluster: CLUSTER,
                node: target,
                key: csr.digest(),
                ca: ca.fingerprint(),
                origin: Origin::Redeem {
                    term: ORIGINAL.term,
                    leader: ORIGINAL.leader,
                    index: ORIGINAL.index,
                    anchors: vec![(1, *client.digest().as_bytes())],
                },
            };
            publication::reserve(&mut owner).unwrap();
            publication::store(
                &mut owner,
                Some(&expected),
                learner.installation(),
                root,
                &leaf,
                &learner.member().unwrap(),
                Some(now),
            )
            .unwrap();
            let live = history_fixture::learner_record(
                &mut slot,
                &owner,
                &learner,
                &expected,
                &leaf,
                (node(1), client.digest()),
            );
            let (mut applied, mut log) = history_fixture::learner_stores(&mut owner);
            let bindings = [
                (node(1), client.digest()),
                (node(3), KeyDigest::of_spki(&[3]).unwrap()),
                (target, csr.digest()),
            ];
            let voters = bindings.map(|(id, _)| id.get());
            let members = Members::new(
                vec![voters.into()],
                voters
                    .into_iter()
                    .map(|id| (id, BasicNode::new(address.to_string())))
                    .collect::<BTreeMap<_, _>>(),
            )
            .unwrap();
            let entries = [
                (
                    LogPos {
                        index: 0,
                        ..ORIGINAL
                    },
                    StoredEntry::Enrollment(Command::Found {
                        cluster: CLUSTER,
                        members: FoundMembers::new(bindings).unwrap(),
                        proposed_at_ms: 100,
                    }),
                ),
                (ORIGINAL, StoredEntry::Blank),
                (PROMOTED, StoredEntry::Membership(encode(&members).unwrap())),
            ];
            for (where_, entry) in &entries {
                applied.apply(*where_, entry).unwrap();
            }
            log.append(&entries).unwrap();
            let sm = SmAdapter(Arc::new(Mutex::new(applied)));
            let epoch = log_id(2, 1, PROMOTED.index + 1).leader_id;
            let sample = Sample::issuer_fixture(epoch, id(PROMOTED), members);
            let events = Arc::new(Mutex::new(Vec::new()));
            let voter_file = base.join("history/voter");
            let revoke = case == "revoke";
            learner.observe_voter_receive({
                let events = events.clone();
                let sm = sm.clone();
                let voter_file = voter_file.clone();
                move |stage| {
                    events.lock().unwrap().push(stage);
                    if matches!(stage, ChannelOpen | ReadbackOpen | HistoryCandidate) {
                        assert!(matches!(sm.0.try_lock(), Err(TryLockError::WouldBlock)));
                        assert!(!voter_file.exists());
                        return;
                    }
                    let mut store =
                        sm.0.try_lock()
                            .expect("disk and final latches are outside the apply guard");
                    assert_eq!(
                        voter_file.is_file(),
                        matches!(stage, HistoryCommitted | Confirmed)
                    );
                    if stage == BeforeReadback && revoke {
                        let next = LogPos {
                            index: PROMOTED.index + 1,
                            ..PROMOTED
                        };
                        assert_eq!(
                            store
                                .apply(
                                    next,
                                    &StoredEntry::Enrollment(Command::Remove {
                                        cluster: CLUSTER,
                                        node: target,
                                        proposed_at_ms: 101,
                                    })
                                )
                                .unwrap(),
                            Some(Outcome::Removed { replay: false })
                        );
                    }
                }
            });
            let (job, credentials, gate) = Job::issuer_receiver_fixture(
                PublishedJoin {
                    owner,
                    custody: learner,
                    expected,
                    leaf,
                    time: Arc::new(pki::FixedTime(unix_seconds)),
                },
                &sm,
                sample,
                clock,
            );
            job.set_receiver_fixture_history(slot, live, &sm).await;
            assert!(base.join("history/strict").is_file());
            let fault = match case {
                "temp-sync" => Some(TestFault::FileSync),
                "final-sync" => Some(TestFault::DirectorySync),
                "substitute" => Some(TestFault::VoterSubstitution),
                _ => None,
            };
            if let Some(fault) = fault {
                job.fault_receiver_fixture_history(fault);
            }
            let claim = Claim {
                cluster: CLUSTER,
                root: ca.fingerprint(),
                membership: PROMOTED,
                epoch,
                sender: (node(1), *client.digest().as_bytes()),
                receiver: (target, *csr.digest().as_bytes()),
            };
            let offer = Offer {
                claim,
                sender_address: address,
                receiver_address: address,
            };
            let dispatch = Spy::exact(None);
            let mut outbound = TransportOwner::new(
                CLUSTER,
                node(1),
                &sm,
                Credentials {
                    root: credentials.root.clone(),
                    leaf: client.cert.clone(),
                    key: client.private_key(),
                    time: credentials.time.clone(),
                },
                dispatch.clone(),
            )
            .unwrap();
            let (mut inbound, _) = TransportOwner::pending_founder(CLUSTER, target);
            let res = make_resources_for_learner(
                CLUSTER,
                target,
                &sm,
                credentials,
                dispatch.clone(),
                Some(gate),
            )
            .unwrap();
            inbound.publish(&sm, res, listener).unwrap();
            inbound.receive_issuer_transfer(job).unwrap();
            if case == "lost-ack" {
                inbound
                    .shared
                    .hooks
                    .drop_issuer_ack
                    .store(true, Ordering::SeqCst);
            }
            let sender = HistorySender {
                ca,
                sealed: Arc::default(),
            };
            let outcome = outbound
                .send_issuer_transfer(sender.clone(), offer)
                .unwrap()
                .outcome()
                .await;
            assert_eq!(
                outcome,
                if matches!(case, "healthy" | "tamper") {
                    TransferOutcome::Installed
                } else {
                    TransferOutcome::Unknown
                }
            );
            assert_eq!(sender.sealed.load(Ordering::SeqCst), 1);
            assert!(matches!(
                outbound.send_issuer_transfer(sender, offer),
                Err(Refusal::Identity)
            ));
            inbound.close().await.unwrap();
            outbound.close().await.unwrap();
            assert_eq!(dispatch.count(), 0);

            let completed = matches!(case, "healthy" | "lost-ack" | "tamper");
            let mut expected_stages = vec![BeforeUnwrap, ChannelOpen, BeforeReadback];
            if case != "revoke" {
                expected_stages.extend([ReadbackOpen, HistoryCandidate]);
            }
            if completed {
                expected_stages.extend([HistoryCommitted, Confirmed]);
            }
            assert_eq!(*events.lock().unwrap(), expected_stages);
            assert_eq!(
                job.receiver_fixture_completion(),
                (completed.then_some(PROMOTED), completed, false)
            );
            assert_eq!(voter_file.is_file(), completed || case == "final-sync");
            assert_eq!(
                base.join("history/.voter.tmp").is_file(),
                case == "temp-sync"
            );
            assert!(base.join("voter-custody/ca-key").is_file());
            // Keep the job/custody and stores owned until the subprocess exits.
            std::mem::forget(log);
        }

        async fn history_receiver_case(selector: &'static str, case: &'static str) {
            if let Some((base, observed)) = history_fixture::probe() {
                assert_eq!(observed, case);
                return history_receiver_child(&base, case).await;
            }
            let layout = Layout::new();
            let base = layout.root.path();
            history_fixture::subprocess(selector, base, case);
            let mut plan = history_fixture::plan(base, Mode::RecoverJoiner);
            let config = fs::read_to_string(&plan.config).unwrap();
            let [peer, enrollment] = config.lines().collect::<Vec<_>>().try_into().unwrap();
            plan.peer = peer.into();
            plan.enrollment = enrollment.into();
            if case == "tamper" {
                let envelope = base.join("voter-custody/ca-key");
                let mut ciphertext = fs::read(&envelope).unwrap();
                let last = ciphertext.last_mut().unwrap();
                *last ^= 1;
                fs::write(&envelope, &ciphertext).unwrap();
            }
            let owner = Owner::acquire(plan).unwrap();
            let recovery = startup_recovery::recover_process(
                owner,
                history_fixture::slot(base),
                &base.join("wrap"),
                &base.join("custody"),
                true,
            );
            if case == "tamper" {
                assert_eq!(
                    recovery.sqlite_opens(),
                    2,
                    "only the read-only pair may open"
                );
            }
            let recovery = recovery.into_ready();
            if matches!(case, "healthy" | "lost-ack" | "final-sync") {
                let Ok(recovery) = recovery else {
                    panic!("complete authentic voter history must reopen")
                };
                assert_eq!(
                    recovery.history.verified().unwrap().voter_position(),
                    Some(PROMOTED)
                );
            } else {
                assert!(
                    recovery.is_err(),
                    "partial or substituted voter history refuses"
                );
            }
        }

        macro_rules! history_receiver_test {
            ($test:ident, $case:literal) => {
                #[tokio::test(flavor = "current_thread")]
                async fn $test() {
                    let (_, selector) = concat!(module_path!(), "::", stringify!($test))
                        .split_once("::")
                        .unwrap();
                    history_receiver_case(selector, $case).await;
                }
            };
        }

        history_receiver_test!(receiver_history_healthy_ack_after_durable_pair, "healthy");
        history_receiver_test!(receiver_history_revocation_before_readback, "revoke");
        history_receiver_test!(
            receiver_history_temp_sync_failure_preserves_partial,
            "temp-sync"
        );
        history_receiver_test!(
            receiver_history_final_sync_failure_qualifies_only_after_exit,
            "final-sync"
        );
        history_receiver_test!(
            receiver_history_postproof_substitution_never_confirms,
            "substitute"
        );
        history_receiver_test!(
            receiver_history_lost_ack_spends_sender_and_recovers,
            "lost-ack"
        );
        history_receiver_test!(receiver_history_ciphertext_tamper_refuses_reopen, "tamper");
    }
}
