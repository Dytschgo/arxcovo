use super::*;
use crate::{
    mcp::vm::tests::{fake_compose_hello, fake_compose_read, fake_compose_reply},
    vm::{ClockReading, VmController},
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, DuplexStream};

const NOW: i64 = 1_800_000_000_000;
const KEY: Id = [0x23; 16];
const PRINCIPAL: &str = "alice";

struct FixtureClock;

impl Clock for FixtureClock {
    fn now(&self) -> ClockReading {
        ClockReading {
            utc_ms: NOW,
            monotonic: std::time::Instant::now(),
        }
    }
}

struct StageProbe {
    managed: ManagedBackupDir,
    opens: AtomicUsize,
}

impl BackupCustody for StageProbe {
    fn namespace_id(&self) -> Option<Id> {
        Some(self.managed.namespace.id)
    }

    fn begin_staging(&self, _: Id) -> Result<Box<dyn StagingWriter>> {
        self.opens.fetch_add(1, Ordering::Relaxed);
        anyhow::bail!("fixture stops at the staging open boundary");
    }

    fn cleanup_partial_staging(&self, _: Id, _: Id, _: Option<HostFileWitness>) -> Result<bool> {
        anyhow::bail!("fixture has no attributed leaves to clean");
    }
}

struct Fixture {
    controller: VmController<FixtureClock>,
    intent: BackupIntent,
    probe: Arc<StageProbe>,
    _state: tempfile::TempDir,
    _root: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Result<Self> {
        let (state, db, target, generation) = crate::store::vm::backup_owner_fixture()?;
        let intent = db
            .transact(|tx| {
                store::admit_backup(
                    tx,
                    PRINCIPAL,
                    &target,
                    crate::vm::RequestId {
                        key: KEY,
                        issued_at_ms: NOW,
                    },
                    generation,
                    1,
                    NOW,
                    |_, _| Ok(Ok(())),
                )
            })?
            .expect("fixture must admit a backup");
        let root = crate::mcp::vm::tests::backup_fixture_root();
        let managed = ManagedBackupDir::new(root.path(), state.path(), None)?;
        Ok(Self {
            controller: VmController::for_backup_test(db, FixtureClock),
            intent,
            probe: Arc::new(StageProbe {
                managed,
                opens: AtomicUsize::new(0),
            }),
            _state: state,
            _root: root,
        })
    }

    async fn drive(&self, host: &BackupHost, transport: DuplexStream) -> Result<BackupIntent> {
        let cancel = Shutdown::default();
        let channel = ComposeChannel::negotiate(transport, self.intent.boot, &cancel)
            .await
            .map_err(|error| anyhow::anyhow!("fixture Compose handshake failed: {error:?}"))?;
        let session = Arc::new(BackupSession::new(self.intent.generation, channel));
        host.drive(
            &self.controller,
            PRINCIPAL,
            KEY,
            &self.intent.target,
            session,
            &cancel,
        )
        .await?;
        self.controller
            .compose_store()
            .transact(|tx| store::backup_replay(tx, PRINCIPAL, KEY))?
            .context("drive must leave a replayable result")
    }

    fn assert_no_backup_files(&self) -> Result<()> {
        assert!(
            fs::read_dir(&self.probe.managed.staging_dir)?
                .next()
                .is_none()
        );
        assert!(
            fs::read_dir(&self.probe.managed.settled_dir)?
                .next()
                .is_none()
        );
        Ok(())
    }

    fn assert_clean_refusal(&self, replay: &BackupIntent, reason: &str) -> Result<()> {
        assert_eq!(replay.failure.as_deref(), Some(reason));
        assert_eq!(replay.backup_state, BackupRecordState::Cleaned);
        assert_eq!(replay.host_staging_charge, 0);
        assert_eq!(replay.retained_charge, 0);
        let db = self.controller.compose_store();
        assert!(
            db.transact(|tx| store::list_partial_uncertain_backups(tx))?
                .is_empty()
        );
        Ok(())
    }
}

#[tokio::test]
async fn namespace_binding_refusal_stops_before_guest_or_staging_io() -> Result<()> {
    let fixture = Fixture::new()?;
    let db = fixture.controller.compose_store();
    let original_namespace = [0xa5; 16];
    assert_ne!(fixture.probe.namespace_id(), Some(original_namespace));
    assert!(db.transact(|tx| store::bind_backup_namespace(
        tx,
        fixture.intent.backup_id,
        original_namespace
    ))?);
    let host = BackupHost::default();
    host.set_custody(db, fixture.probe.clone())?;

    let (transport, mut peer) = tokio::io::duplex(4096);
    let boot = fixture.intent.boot;
    let guest = async move {
        fake_compose_hello(&mut peer, boot).await;
        peer.read(&mut [0; 1]).await
    };
    let (result, guest_read) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(fixture.drive(&host, transport), guest)
    })
    .await?;
    let replay = result?;
    assert_eq!(
        guest_read?, 0,
        "a refused namespace must receive no guest request"
    );
    assert_eq!(replay.status, BackupOpStatus::Interrupted);
    assert_eq!(
        replay.failure.as_deref(),
        Some("backup_custody_unavailable")
    );
    assert!(!replay.sent && !replay.has_staging_witness);
    assert_eq!(replay.backup_state, BackupRecordState::PartialUncertain);
    assert_eq!(
        replay.host_staging_charge,
        fixture.intent.host_staging_charge
    );
    let stored: Id = db.transact(|tx| {
        Ok(tx.query_row(
            "SELECT directory_id FROM vm_compose_backups WHERE id=?1",
            [fixture.intent.backup_id],
            |row| row.get(0),
        )?)
    })?;
    assert_eq!(stored, original_namespace);
    assert_eq!(fixture.probe.opens.load(Ordering::Relaxed), 0);
    fixture.assert_no_backup_files()
}

async fn return_backup_metadata(
    mut peer: DuplexStream,
    intent: &BackupIntent,
    total_bytes: u64,
    before_reply: impl FnOnce(),
) {
    fake_compose_hello(&mut peer, intent.boot).await;
    let op = hex::encode(intent.id);
    let Req::ComposeOperation { id, operation_id } = fake_compose_read(&mut peer).await else {
        panic!("expected operation query while capacity is available");
    };
    assert_eq!(operation_id, op);
    fake_compose_reply(
        &mut peer,
        Resp::ComposeOperationState {
            id,
            operation: OperationView {
                operation_id,
                kind: OperationKind::Backup,
                project_id: intent.target.project.clone(),
                revision: intent.revision,
                state: OperationState::Succeeded,
                stage: OperationStage::Settled,
                failure: None,
                restored_previous: false,
            },
        },
    )
    .await;
    let Req::ComposeBackupMeta { id, operation_id } = fake_compose_read(&mut peer).await else {
        panic!("expected backup metadata request");
    };
    assert_eq!(operation_id, op);
    before_reply();
    fake_compose_reply(
        &mut peer,
        Resp::ComposeBackupReady {
            id,
            operation_id,
            project_id: intent.target.project.clone(),
            revision: intent.revision,
            total_bytes,
            chunks: chunk_count(total_bytes).expect("fixture size must have a chunk count"),
            digest: "a".repeat(64),
        },
    )
    .await;
    let Req::ComposeBackupRelease { id, operation_id } = fake_compose_read(&mut peer).await else {
        panic!("expected guest release without a chunk request");
    };
    assert_eq!(operation_id, op);
    fake_compose_reply(
        &mut peer,
        Resp::ComposeBackupReleased {
            id,
            operation_id,
            removed: true,
        },
    )
    .await;
}

#[tokio::test]
async fn capacity_recheck_refuses_before_opening_staging_and_releases_the_charge() -> Result<()> {
    for capacity_available in [false, true] {
        let fixture = Fixture::new()?;
        let db = fixture.controller.compose_store();
        db.transact(|tx| store::mark_backup_sent(tx, fixture.intent.id))?;
        let capacity = Arc::new(AtomicBool::new(true));
        let sample = capacity.clone();
        let mut host = BackupHost::default();
        host.install_native(db, fixture.probe.clone(), move || {
            Some(Capacity {
                free_bytes: if sample.load(Ordering::SeqCst) {
                    u64::MAX
                } else {
                    0
                },
                managed_bytes: 0,
            })
        })?;

        let (transport, peer) = tokio::io::duplex(4096);
        let guest = return_backup_metadata(peer, &fixture.intent, 64, || {
            capacity.store(capacity_available, Ordering::SeqCst);
        });
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(fixture.drive(&host, transport), guest)
        })
        .await?;
        let replay = result?;
        assert_eq!(replay.status, BackupOpStatus::Failed);
        assert_eq!(
            fixture.probe.opens.load(Ordering::Relaxed),
            usize::from(capacity_available)
        );
        assert!(!replay.has_staging_witness);
        if capacity_available {
            // Healthy capacity reaches the staging probe, which deliberately refuses the open.
            assert_eq!(
                replay.failure.as_deref(),
                Some("host_staging_create_failed")
            );
        } else {
            fixture.assert_clean_refusal(&replay, "backup_capacity_unavailable")?;
        }
        fixture.assert_no_backup_files()?;
    }
    Ok(())
}

#[tokio::test]
async fn enrolled_byte_cap_refuses_oversized_metadata_before_opening_staging() -> Result<()> {
    for oversized in [true, false] {
        let fixture = Fixture::new()?;
        let db = fixture.controller.compose_store();
        db.transact(|tx| store::mark_backup_sent(tx, fixture.intent.id))?;
        let mut host = BackupHost::default();
        host.install_native(db, fixture.probe.clone(), || {
            Some(Capacity {
                free_bytes: u64::MAX,
                managed_bytes: 0,
            })
        })?;
        let total_bytes = fixture.intent.max_bytes + u64::from(oversized);
        assert!(
            total_bytes <= MAX_BACKUP_BYTES,
            "the absolute cap must allow this fixture"
        );
        let (transport, peer) = tokio::io::duplex(4096);
        let guest = return_backup_metadata(peer, &fixture.intent, total_bytes, || {});
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(fixture.drive(&host, transport), guest)
        })
        .await?;
        let replay = result?;
        assert_eq!(replay.status, BackupOpStatus::Failed);
        assert_eq!(
            fixture.probe.opens.load(Ordering::Relaxed),
            usize::from(!oversized)
        );
        assert!(!replay.has_staging_witness);
        if oversized {
            fixture.assert_clean_refusal(&replay, "invalid_backup_metadata")?;
        } else {
            assert_eq!(
                replay.failure.as_deref(),
                Some("host_staging_create_failed")
            );
        }
        fixture.assert_no_backup_files()?;
    }
    Ok(())
}
