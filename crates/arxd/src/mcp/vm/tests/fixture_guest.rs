/// Copy the sealed fixture pair into the candidate's exclusive leaves and
/// run its private first boot. A failure reports what each candidate
/// slot is proven to hold; this worker may dispose only of an object it
/// created and identified itself.
async fn copy_and_provision(
    artifacts: &Artifacts,
    (golden, proofs): Pair,
    slots: PairSlots,
    fault: Option<StaticFault>,
    cancel: &Shutdown,
    probe_delay_ms: Arc<AtomicU64>,
) -> Result<([ArtifactEvidence; 2], FixtureOrigin), CopyFailure> {
    use crate::vm::CandidateSlot::{Absent, Retained, Unknown};
    let failed = |slots| CopyFailure {
        reason: FailureReason::CloneFailed,
        slots,
    };
    let bytes = |slot: ArtifactSlot, proof: ArtifactEvidence| -> Result<Vec<u8>> {
        use std::io::{Read, Seek};
        let path = artifacts.0.path(slot.role, slot.key);
        ensure!(
            fs::symlink_metadata(&path)?.is_file(),
            "invalid static fixture source"
        );
        let mut file = fs::File::open(&path)?;
        ensure!(
            proof.pin.verify(&mut file, 131_072)?,
            "static fixture source changed"
        );
        file.rewind()?;
        let mut content = Vec::new();
        file.take(131_073).read_to_end(&mut content)?;
        ensure!(
            content.len() as u64 == proof.pin.size
                && Sha256::digest(&content)[..] == proof.pin.sha256,
            "invalid static fixture length or digest"
        );
        Ok(content)
    };
    // Source reads and header checks precede every destination effect.
    let source = (|| {
        let disk = bytes(golden.disk, proofs[0])?;
        let vars = bytes(golden.vars, proofs[1])?;
        crate::vm::qemu_img::inspect_header(&disk, None)
            .map_err(|_| anyhow::anyhow!("invalid static fixture image"))?;
        Ok::<_, anyhow::Error>((disk, vars))
    })();
    let Ok((disk, vars)) = source else {
        return Err(CopyFailure::untouched(FailureReason::CloneFailed));
    };
    // An exclusive create that fails may still have left an object.
    let Ok(disk_file) = artifacts.stage(slots.disk, &disk) else {
        return Err(failed([Unknown, Absent]));
    };
    match fault {
        Some(StaticFault::AfterDisk { dispose }) => {
            let disk_slot = if dispose && artifacts.remove(slots.disk, disk_file).is_ok() {
                Absent
            } else {
                Retained(disk_file)
            };
            return Err(failed([disk_slot, Absent]));
        }
        Some(StaticFault::Interrupted) => {
            use std::io::Write;
            let path = artifacts.0.path(slots.vars.role, slots.vars.key);
            if let Ok(mut file) = fs::File::create_new(path) {
                let _ = file.write_all(&vars[..vars.len() / 2]);
            }
            return Err(failed([Retained(disk_file), Unknown]));
        }
        Some(StaticFault::ReplaceBeforeBoot) | None => {}
    }
    let Ok(vars_file) = artifacts.stage(slots.vars, &vars) else {
        return Err(failed([Retained(disk_file), Unknown]));
    };
    let files = [disk_file, vars_file];
    let committed = [Retained(disk_file), Retained(vars_file)];
    if let Some(StaticFault::ReplaceBeforeBoot) = fault {
        let path = artifacts.0.path(slots.disk.role, slots.disk.key);
        let _ = fs::rename(&path, path.with_file_name("moved-original"));
        let _ = artifacts.stage(slots.disk, &disk);
    }
    // The first private boot uses the same recorded-pair check as a
    // later start: identity and content through held handles.
    for (slot, proof) in [(slots.disk, disk_file), (slots.vars, vars_file)] {
        artifacts
            .verify(slot, proof)
            .map_err(|_| failed(committed))?;
    }
    let boot = Boot::start(cancel).await.map_err(|_| CopyFailure {
        reason: FailureReason::BootFailed,
        slots: committed,
    })?;
    let origin = FixtureOrigin::with_probe_delay(slots.disk.generation, probe_delay_ms);
    // Finish the private boot even when the synthetic provisioning fails.
    boot.stop().await.map_err(|_| CopyFailure {
        reason: FailureReason::DirtyStop,
        slots: committed,
    })?;
    let origin = origin.map_err(|_| CopyFailure {
        reason: FailureReason::HealthFailed,
        slots: committed,
    })?;
    Ok((files, origin))
}

/// Marks a VM as held by a fixture worker until the worker finishes.
struct Working(Arc<Mutex<Live>>, Arc<std::sync::Condvar>, Id);

impl Drop for Working {
    fn drop(&mut self) {
        if let Ok(mut live) = self.0.lock() {
            live.working.remove(&self.2);
            live.snapshot_cancels.remove(&self.2);
            self.1.notify_all();
        }
    }
}

async fn released(hold: Option<Arc<Notify>>, cancel: &Shutdown) -> bool {
    if let Some(hold) = hold {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return false,
            () = hold.notified() => {}
        }
    }
    !cancel.is_cancelled()
}

fn guest_result(status: arx_guest::ScriptStatus, code: Option<u32>) -> Option<ScriptResult> {
    use arx_guest::ScriptStatus::*;
    Some(match status {
        Exited => ScriptResult::Exited(code?),
        Unavailable => ScriptResult::Unavailable,
        TimedOut => ScriptResult::TimedOut,
        LaunchFailed => ScriptResult::LaunchFailed,
        Terminated => ScriptResult::Terminated,
    })
}

type Monitor = Qmp<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>;
struct Boot {
    channel: GuestChannel<DuplexStream>,
    qmp: Monitor,
    peer: JoinHandle<Result<()>>,
    guest: JoinHandle<Result<()>>,
    origin: Option<crate::vm::static_web::OriginPortLease>,
    publish_origin: Option<Origin>,
    writer_epoch: Id,
}

/// Classified fixture boot failure. The receipt stays the sanitized
/// `boot_failed` / `cleanup_unconfirmed` pair; the stage is test-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FixtureBootStage {
    ArtifactHold,
    PortReservation,
    QmpGuestReadiness,
    TlsIo,
    TlsTimeout,
}

impl FixtureBootStage {
    const fn label(self) -> &'static str {
        match self {
            Self::ArtifactHold => "artifact_hold",
            Self::PortReservation => "port_reservation",
            Self::QmpGuestReadiness => "qmp_guest_readiness",
            Self::TlsIo => "tls_io",
            Self::TlsTimeout => "tls_timeout",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct FixtureBootFault {
    stage: Option<FixtureBootStage>,
}

impl FixtureBootFault {
    const fn at(stage: FixtureBootStage) -> Self {
        Self { stage: Some(stage) }
    }

    const fn unstaged() -> Self {
        Self { stage: None }
    }
}

/// Synthetic guest endpoint and independently configured host trust.
/// This fixture has no production serial encoder, and never logs key bytes.
struct FixtureOrigin {
    generation: Id,
    name: String,
    guest: Arc<rustls::ServerConfig>,
    expired_guest: Arc<rustls::ServerConfig>,
    untrusted_guest: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
    probe_delay_ms: Arc<AtomicU64>,
}

impl FixtureOrigin {
    fn new(generation: Id) -> Result<Self> {
        Self::with_probe_delay(generation, Arc::new(AtomicU64::new(0)))
    }

    fn with_probe_delay(generation: Id, probe_delay_ms: Arc<AtomicU64>) -> Result<Self> {
        use crate::vm::static_web::StaticOriginIdentity;
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
            KeyUsagePurpose,
        };
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        let plan = StaticOriginIdentity::for_generation(generation).provisioning();
        let name = plan.server_name().to_owned();
        let now = time::OffsetDateTime::now_utc();
        let mut ca = CertificateParams::default();
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        ca.not_before = now - time::Duration::days(3);
        ca.not_after = now + time::Duration::days(3);
        let ca_key = KeyPair::generate()?;
        let certificate = ca.self_signed(&ca_key)?;
        let issuer = Issuer::new(ca, ca_key);
        let mut untrusted_ca = CertificateParams::default();
        untrusted_ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        untrusted_ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        untrusted_ca.not_before = now - time::Duration::days(3);
        untrusted_ca.not_after = now + time::Duration::days(3);
        let untrusted_ca_key = KeyPair::generate()?;
        let _ = untrusted_ca.self_signed(&untrusted_ca_key)?;
        let untrusted_issuer = Issuer::new(untrusted_ca, untrusted_ca_key);
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let sign_leaf = |not_before,
                         not_after,
                         cert: rcgen::Certificate,
                         key: KeyPair|
         -> Result<Arc<rustls::ServerConfig>> {
            let _ = (not_before, not_after);
            Ok(Arc::new(
                rustls::ServerConfig::builder_with_provider(provider.clone())
                    .with_safe_default_protocol_versions()?
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![cert.der().clone()],
                        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                    )?,
            ))
        };
        let make_leaf = |not_before, not_after| -> Result<CertificateParams> {
            let mut leaf = CertificateParams::new(vec![name.clone()])?;
            leaf.not_before = not_before;
            leaf.not_after = not_after;
            leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            Ok(leaf)
        };
        let key = KeyPair::generate()?;
        let cert = make_leaf(
            now - time::Duration::minutes(1),
            now + time::Duration::days(1),
        )?
        .signed_by(&key, &issuer)?;
        let guest = sign_leaf((), (), cert, key)?;
        let expired_key = KeyPair::generate()?;
        let expired_cert = make_leaf(now - time::Duration::days(2), now - time::Duration::days(1))?
            .signed_by(&expired_key, &issuer)?;
        let expired_guest = sign_leaf((), (), expired_cert, expired_key)?;
        let untrusted_key = KeyPair::generate()?;
        let untrusted_cert = make_leaf(
            now - time::Duration::minutes(1),
            now + time::Duration::days(1),
        )?
        .signed_by(&untrusted_key, &untrusted_issuer)?;
        let untrusted_guest = sign_leaf((), (), untrusted_cert, untrusted_key)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.der().clone())?;
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            generation,
            name,
            guest,
            expired_guest,
            untrusted_guest,
            client: Arc::new(client),
            probe_delay_ms,
        })
    }

    async fn probe(
        &self,
        lease: &crate::vm::static_web::OriginPortLease,
        expected: String,
    ) -> std::result::Result<(), FixtureBootFault> {
        self.probe_with(lease, expected, self.guest.clone(), &Shutdown::default())
            .await
    }

    /// Both sides of the health exchange, including an optional client
    /// delay, run until they finish or the fixture shuts down.
    /// [`FIXTURE_TLS_DEADLINE`] is only the hang guard.
    async fn probe_with(
        &self,
        lease: &crate::vm::static_web::OriginPortLease,
        expected: String,
        guest_config: Arc<rustls::ServerConfig>,
        cancel: &Shutdown,
    ) -> std::result::Result<(), FixtureBootFault> {
        const REQUEST: &[u8] =
            b"GET /arx-health HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n";
        const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n";
        let listener = tokio::net::TcpListener::from_std(
            lease
                .fixture_listener()
                .map_err(|_| FixtureBootFault::at(FixtureBootStage::PortReservation))?,
        )
        .map_err(|_| FixtureBootFault::at(FixtureBootStage::PortReservation))?;
        let address = listener
            .local_addr()
            .map_err(|_| FixtureBootFault::at(FixtureBootStage::PortReservation))?;
        let tls = tokio_rustls::TlsAcceptor::from(guest_config);
        let connector = tokio_rustls::TlsConnector::from(self.client.clone());
        let delay = Duration::from_millis(
            self.probe_delay_ms
                .load(std::sync::atomic::Ordering::Relaxed),
        );
        let guest = async {
            let (socket, _) = listener.accept().await?;
            let mut stream = tls.accept(socket).await?;
            let mut request = [0; REQUEST.len()];
            stream.read_exact(&mut request).await?;
            ensure!(request == REQUEST, "invalid fixture health request");
            stream.write_all(RESPONSE).await?;
            Ok::<_, anyhow::Error>(())
        };
        let host = async {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let socket = tokio::net::TcpStream::connect(address).await?;
            let mut stream = connector.connect(expected.try_into()?, socket).await?;
            stream.write_all(REQUEST).await?;
            let mut response = [0; RESPONSE.len()];
            stream.read_exact(&mut response).await?;
            ensure!(response == RESPONSE, "invalid fixture health response");
            Ok::<_, anyhow::Error>(())
        };
        let exchange = async { tokio::try_join!(host, guest).map(|_| ()) };
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(FixtureBootFault::unstaged()),
            result = tokio::time::timeout(FIXTURE_TLS_DEADLINE, exchange) => match result {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(FixtureBootFault::at(FixtureBootStage::TlsIo)),
                Err(_) => Err(FixtureBootFault::at(FixtureBootStage::TlsTimeout)),
            },
        }
    }
}

const FIXTURE_CERT_MARKER_OFFSET: u64 = 4097;

impl Boot {
    async fn start_static(
        artifacts: &Artifacts,
        (slots, [disk, vars]): Pair,
        identity: &FixtureOrigin,
        cancel: &Shutdown,
    ) -> std::result::Result<Self, FixtureBootFault> {
        use std::io::{Read, Seek, SeekFrom};
        let artifact = || FixtureBootFault::at(FixtureBootStage::ArtifactHold);
        let port = || FixtureBootFault::at(FixtureBootStage::PortReservation);
        let mut held_disk = artifacts
            .hold(slots.disk, disk, false)
            .map_err(|_| artifact())?;
        let held_vars = artifacts
            .hold(slots.vars, vars, false)
            .map_err(|_| artifact())?;
        let cert_marker = if disk.pin.size > FIXTURE_CERT_MARKER_OFFSET {
            held_disk
                .file
                .seek(SeekFrom::Start(FIXTURE_CERT_MARKER_OFFSET))
                .map_err(|_| artifact())?;
            let mut byte = [0u8; 1];
            held_disk
                .file
                .read_exact(&mut byte)
                .map_err(|_| artifact())?;
            byte[0]
        } else {
            0
        };
        drop(held_disk);
        drop(held_vars);
        let guest_config = match cert_marker {
            b'E' => identity.expired_guest.clone(),
            b'U' => identity.untrusted_guest.clone(),
            _ => identity.guest.clone(),
        };
        let origin = crate::vm::static_web::OriginPortLease::acquire().map_err(|_| port())?;
        if !origin.verify() {
            return Err(port());
        }
        let mut boot = Self::start(cancel)
            .await
            .map_err(|_| FixtureBootFault::at(FixtureBootStage::QmpGuestReadiness))?;
        if let Err(fault) = identity
            .probe_with(&origin, identity.name.clone(), guest_config, cancel)
            .await
        {
            // Keep the probe stage when release itself fails.
            let _ = boot.release().await;
            return Err(fault);
        }
        let port_number = origin.port().try_into().map_err(|_| port())?;
        let boot_id = crate::store::vm::new_id().map_err(|_| FixtureBootFault::unstaged())?;
        boot.publish_origin = Some(Origin {
            generation: slots.disk.generation,
            source_generation: identity.generation,
            boot: boot_id,
            port: port_number,
            ca_path: artifacts.0.path("origin_ca", slots.disk.generation),
            ca_receipt: crate::vm::paths::ArtifactPin {
                size: 1,
                sha256: [1; 32],
            },
            retired: crate::vm::runtime::publication::Retirement::default(),
        });
        boot.origin = Some(origin);
        Ok(boot)
    }

    async fn start(cancel: &Shutdown) -> Result<Self> {
        let (host, mut peer) = tokio::io::duplex(4096);
        let (serial, guest) = tokio::io::duplex(8192);
        let peer = tokio::spawn(async move {
            let [major, minor, micro] = crate::vm::qemu_args::QEMU_VERSION
                .split('.')
                .map(|part| part.parse::<u32>().unwrap())
                .collect::<Vec<_>>()[..]
            else {
                unreachable!("pinned QEMU version is major.minor.micro");
            };
            let greeting = json!({"QMP":{"version":{"qemu":{"major":major,"minor":minor,"micro":micro},"package":""},"capabilities":[]}});
            peer.write_all(format!("{greeting}\n").as_bytes()).await?;
            let mut peer = BufReader::new(peer);
            for (id, command, result) in [
                (1, "qmp_capabilities", json!({})),
                (
                    2,
                    "query-status",
                    json!({"status":"prelaunch","running":false}),
                ),
                (3, "cont", json!({})),
                (4, "system_powerdown", json!({})),
            ] {
                let mut line = String::new();
                if peer.read_line(&mut line).await? == 0 {
                    return Ok(());
                }
                ensure!(
                    serde_json::from_str::<Value>(&line)? == json!({"execute":command,"id":id}),
                    "unexpected fixture QMP command"
                );
                send(&mut peer, json!({"return":result,"id":id})).await?;
                if id == 3 {
                    send(&mut peer, json!({"event":"VSERPORT_CHANGE","data":{"id":crate::vm::qemu_args::GUEST_PORT_ID,"open":true}})).await?;
                }
            }
            send(
                &mut peer,
                json!({"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"}}),
            )
            .await
        });
        let guest = tokio::spawn(guest_peer(guest));
        let (read, write) = split(host);
        let started = async {
            let mut qmp = Qmp::handshake(read, write, cancel).await?;
            qmp.release_startup_hold(cancel, || true).await?;
            let channel = GuestChannel::ready(serial, &mut qmp, cancel).await?;
            Ok::<_, crate::vm::qmp::ChannelError>((qmp, channel))
        }
        .await;
        if let Ok((qmp, channel)) = started {
            Ok(Self {
                channel,
                qmp,
                peer,
                guest,
                origin: None,
                publish_origin: None,
                writer_epoch: [0; 16],
            })
        } else {
            peer.await??;
            guest.await??;
            anyhow::bail!("fixture boot unconfirmed")
        }
    }

    async fn force_release(self) -> Result<()> {
        if let Some(origin) = &self.publish_origin {
            origin.retired.retire();
        }
        self.peer.abort();
        self.guest.abort();
        drop(self.qmp);
        drop(self.channel);
        let _ = self.peer.await;
        let _ = self.guest.await;
        Ok(())
    }

    async fn release(self) -> Result<()> {
        if let Some(origin) = &self.publish_origin {
            origin.retired.retire();
        }
        drop(self.qmp);
        drop(self.channel);
        self.peer.await??;
        self.guest.await??;
        Ok(())
    }

    async fn stop(self) -> Result<()> {
        let stopped = self.qmp.powerdown(&Shutdown::default()).await;
        drop(self.channel);
        self.peer.await??;
        self.guest.await??;
        ensure!(stopped.is_ok(), "fixture stop unconfirmed");
        Ok(())
    }
}

async fn send(peer: &mut BufReader<DuplexStream>, value: Value) -> Result<()> {
    Ok(peer
        .get_mut()
        .write_all(format!("{value}\n").as_bytes())
        .await?)
}

async fn guest_peer(mut stream: DuplexStream) -> Result<()> {
    use arx_guest::{Request, Response, ScriptExecution, ScriptStatus};
    while let Ok(length) = stream.read_u32().await {
        ensure!(
            length as usize <= arx_guest::MAX_FRAME,
            "fixture frame length"
        );
        let mut payload = vec![0; length as usize + 4];
        payload[..4].copy_from_slice(&length.to_be_bytes());
        stream.read_exact(&mut payload[4..]).await?;
        let request =
            arx_guest::read_frame::<Request>(&mut payload.as_slice())?.expect("fixture request");
        let response = match request {
            Request::Hello { version, challenge } => Response::HelloAck {
                version,
                challenge,
                script_execution: ScriptExecution::Available,
            },
            Request::RunScript { id, script, .. }
                if matches!(
                    script.as_str(),
                    "exit 7" | "exit 0" | VAULT_EXIT_7 | VAULT_EXIT_0
                ) =>
            {
                Response::ScriptResult {
                    id,
                    status: ScriptStatus::Exited,
                    exit_code: Some(if matches!(script.as_str(), "exit 7" | VAULT_EXIT_7) {
                        7
                    } else {
                        0
                    }),
                }
            }
            _ => anyhow::bail!("unexpected fixture guest request"),
        };
        let mut frame = Vec::new();
        arx_guest::write_frame(&mut frame, &response)?;
        ensure!(
            !frame
                .windows(VAULT_CANARY.len())
                .any(|window| window == VAULT_CANARY.as_bytes()),
            "fixture guest response leaked script bytes"
        );
        stream.write_all(&frame).await?;
    }
    Ok(())
}
