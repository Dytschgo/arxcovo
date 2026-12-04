// -------------------------------------------------------------------------
// Docker E4 protected SQLite backup tests
// -------------------------------------------------------------------------

pub(crate) fn backup_fixture_root() -> tempfile::TempDir {
    let root = crate::service::application::tests::private_temp();
    protect_fixture(root.path(), true).unwrap();
    for name in ["settled", "staging"] {
        let child = root.path().join(name);
        fs::create_dir(&child).unwrap();
        protect_fixture(&child, true).unwrap();
    }
    root
}

#[test]
fn backup_fixture_custody_directories_have_the_current_owner() {
    let root = backup_fixture_root();
    for path in [
        root.path().to_owned(),
        root.path().join("staging"),
        root.path().join("settled"),
    ] {
        crate::local::require_owner(&path).unwrap();
        crate::security::private(&path).unwrap();
    }
}

fn enroll_backup_project(
    h: &Harness,
    vm_id: Id,
    project: &str,
    release_id: Id,
    max_bytes: u64,
) -> (compose::Target, Id) {
    use crate::store::vm::compose as db;
    use arx_guest::compose as guest;

    let vm = hex::encode(vm_id);
    let enrollment: compose::ReleaseInput = serde_json::from_value(json!({
        "vm_id": vm,
        "release_id": hex::encode(release_id),
        "manifest": {
            "schema": guest::MANIFEST_SCHEMA,
            "project_id": project,
            "volumes": [{"name": "data", "uid": 10001, "gid": 10001}],
            "secrets": [],
            "services": [{
                "name": "web",
                "image": format!("example.invalid/calm@sha256:{}", "c".repeat(64)),
                "platform": guest::PLATFORM,
                "uid": 10001,
                "gid": 10001,
                "read_only_rootfs": true,
                "http_port": 8080,
                "health_path": "/health",
                "environment": [],
                "mounts": [{"volume": "data", "target": "/data", "read_only": false}],
                "secrets": [],
                "limits": {"cpu_millis": 500, "memory_mib": 512, "pids": 64}
            }]
        }
    }))
    .unwrap();
    let enrolled = enrollment.enroll().unwrap();
    let target = enrolled.target.clone();
    let store = h.supervisor().controller.compose_store();
    db::enroll(store, &[enrolled]).unwrap();
    let generation = store
        .transact(|tx| db::boot(tx, "alpha", &target))
        .unwrap()
        .unwrap();
    // Mark revision 1 committed on this project so backups have a committed anchor.
    store
        .transact(|tx| {
            tx.execute(
                "UPDATE vm_compose_projects SET desired='started', last_revision=1, committed=1,
                     committed_release=?3, rendered_revision=1, rendered_release=?3, settled_generation=?4
                     WHERE vm=?1 AND project=?2",
                rusqlite::params![vm_id, project, release_id, generation],
            )?;
            Ok(())
        })
        .unwrap();
    h.supervisor()
        .controller
        .enroll_compose_backup_target(vm_id, project, "data", "calm-life.sqlite3", max_bytes)
        .unwrap();

    (target, generation)
}

async fn setup_compose_backup_project(
    h: &Harness,
    a: &Client,
    key_base: u64,
    max_bytes: u64,
) -> (
    Value,
    Id,
    Id,
    compose::Target,
    tempfile::TempDir,
    Arc<compose_backup::ManagedBackupDir>,
) {
    let (vm, _) = enrolled(h, a, key_base).await;
    let vm_id = parse_id(vm.as_str().unwrap()).unwrap();
    let (target, generation) = enroll_backup_project(h, vm_id, "calm-life", [0x61; 16], max_bytes);
    let backup_root = backup_fixture_root();
    let managed = Arc::new(
        compose_backup::ManagedBackupDir::new(backup_root.path(), h.temp.path(), None).unwrap(),
    );
    *h.supervisor().compose_backup.custody.lock().unwrap() = Some(managed.clone());
    *h.supervisor().compose_backup.capacity.lock().unwrap() = Some(Capacity {
        free_bytes: 150 * 1024 * 1024 * 1024,
        managed_bytes: 0,
    });
    (vm, vm_id, generation, target, backup_root, managed)
}

async fn poll_compose_backup_terminal(client: &Client, args: &Value) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let reply = call(client, "compose_backup", args.clone()).await;
        if reply["state"] != "pending" {
            return reply;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "compose_backup timed out: {reply}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn make_wal_sqlite_bytes(
    dir: &Path,
    name: &str,
    rows: &[(&str, i64)],
    pad_bytes: usize,
) -> (Vec<u8>, String) {
    let vol = dir.join(format!("vol-{name}"));
    let stage = dir.join(format!("stage-{name}"));
    fs::create_dir_all(&vol).unwrap();
    fs::create_dir_all(&stage).unwrap();
    let db_path = vol.join("calm-life.sqlite3");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE events(id INTEGER PRIMARY KEY, label TEXT NOT NULL, val INTEGER NOT NULL);
             CREATE TABLE pad(id INTEGER PRIMARY KEY, data BLOB NOT NULL);",
    )
    .unwrap();
    for (label, val) in rows {
        conn.execute(
            "INSERT INTO events(label, val) VALUES(?1, ?2)",
            rusqlite::params![label, val],
        )
        .unwrap();
    }
    if pad_bytes > 0 {
        let blob = vec![0x5au8; pad_bytes];
        conn.execute("INSERT INTO pad(data) VALUES(?1)", [blob])
            .unwrap();
    }
    assert!(vol.join("calm-life.sqlite3-wal").exists());
    let staged = stage.join("out.sqlite3");
    let meta = arx_guest::compose_backup::backup_sqlite_online(
        &vol,
        "calm-life.sqlite3",
        &staged,
        arx_guest::compose_backup::MAX_BACKUP_BYTES,
        std::time::Instant::now() + Duration::from_secs(15),
    )
    .unwrap();
    drop(conn);
    let bytes = fs::read(&staged).unwrap();
    assert_eq!(bytes.len() as u64, meta.total_bytes);
    assert_eq!(&bytes[18..20], &[1, 1]);
    (bytes, meta.digest)
}

async fn backup_test_peer(h: &Harness, vm: Id, generation: Id, boot: u64) -> DuplexStream {
    let (host_io, mut peer) = tokio::io::duplex(256 * 1024);
    let supervisor = h.supervisor();
    let (channel, ()) = tokio::join!(
        crate::vm::guest::ComposeChannel::negotiate(host_io, boot, &supervisor.cancel),
        fake_compose_hello(&mut peer, boot)
    );
    supervisor
        .controller
        .compose_store()
        .transact(|tx| crate::store::vm::compose::register_boot(tx, vm, generation, boot))
        .unwrap();
    supervisor
        .compose_backup
        .attach(
            vm,
            compose_backup::BackupSession::new(generation, channel.unwrap()),
        )
        .unwrap();
    peer
}

async fn serve_backup_payloads(
    mut peer: DuplexStream,
    boot: u64,
    mut payloads: std::collections::VecDeque<(Vec<u8>, String)>,
    releases: Arc<AtomicU64>,
    return_after_last_release: bool,
) -> DuplexStream {
    use arx_guest::compose::ComposeRequest as Req;

    let mut active: Option<(String, Vec<u8>, String)> = None;
    loop {
        use tokio::io::AsyncReadExt;
        let Ok(len) = peer.read_u32().await else {
            break;
        };
        let mut buf = vec![0; len as usize];
        if peer.read_exact(&mut buf).await.is_err() {
            break;
        }
        let req: Req = serde_json::from_slice(&buf).unwrap();
        let (resp, should_break) = handle_backup_payload_request(
            req,
            boot,
            &mut payloads,
            &mut active,
            &releases,
            return_after_last_release,
        );
        fake_compose_reply(&mut peer, resp).await;
        if should_break {
            break;
        }
    }
    peer
}

fn handle_backup_payload_request(
    req: arx_guest::compose::ComposeRequest,
    boot: u64,
    payloads: &mut std::collections::VecDeque<(Vec<u8>, String)>,
    active: &mut Option<(String, Vec<u8>, String)>,
    releases: &Arc<AtomicU64>,
    return_after_last_release: bool,
) -> (arx_guest::compose::ComposeResponse, bool) {
    use arx_guest::compose::{
        ComposeRequest as Req, ComposeResponse as Resp, RejectCode, encode_base64,
    };
    use arx_guest::compose_backup::{BACKUP_CHUNK_BYTES, chunk_count};

    match req {
        Req::ComposeOperation { id, operation_id } => {
            let resp = match active {
                Some((op, _, _)) if *op == operation_id => {
                    backup_succeeded_response(id, operation_id, "calm-life".into())
                }
                _ => Resp::ComposeRejected {
                    id,
                    code: RejectCode::UnknownOperation,
                    rule: None,
                },
            };
            (resp, false)
        }
        Req::ComposeBackupBegin {
            id,
            operation_id,
            generation: g,
            project_id,
            volume,
            database,
            ..
        } => {
            assert_eq!(g, boot);
            assert_eq!(project_id, "calm-life");
            assert_eq!(volume, "data");
            assert_eq!(database, "calm-life.sqlite3");
            let (data, digest) = payloads.pop_front().unwrap();
            *active = Some((operation_id.clone(), data, digest));
            (
                backup_succeeded_response(id, operation_id, project_id),
                false,
            )
        }
        Req::ComposeBackupMeta { id, operation_id } => {
            let (op, data, digest) = active.as_ref().unwrap();
            assert_eq!(op, &operation_id);
            (
                Resp::ComposeBackupReady {
                    id,
                    operation_id,
                    project_id: "calm-life".into(),
                    revision: 1,
                    total_bytes: data.len() as u64,
                    chunks: chunk_count(data.len() as u64).unwrap(),
                    digest: digest.clone(),
                },
                false,
            )
        }
        Req::ComposeBackupChunk {
            id,
            operation_id,
            index,
        } => {
            let (op, data, _) = active.as_ref().unwrap();
            assert_eq!(op, &operation_id);
            let start = index as usize * BACKUP_CHUNK_BYTES;
            let end = (start + BACKUP_CHUNK_BYTES).min(data.len());
            (
                Resp::ComposeBackupData {
                    id,
                    operation_id,
                    index,
                    data: encode_base64(&data[start..end]),
                },
                false,
            )
        }
        Req::ComposeBackupRelease { id, operation_id } => {
            if active
                .as_ref()
                .is_some_and(|(op, _, _)| op == &operation_id)
            {
                *active = None;
            }
            releases.fetch_add(1, Ordering::SeqCst);
            let done = return_after_last_release && payloads.is_empty();
            (
                Resp::ComposeBackupReleased {
                    id,
                    operation_id,
                    removed: true,
                },
                done,
            )
        }
        _ => panic!("unexpected compose request"),
    }
}

fn admit_test_backup(
    h: &Harness,
    target: &compose::Target,
    nonce: u64,
) -> compose_backup::BackupIntent {
    let supervisor = h.supervisor();
    let session = supervisor.compose_backup.session(target.vm).unwrap();
    let now = supervisor.controller.compose_now().unwrap();
    supervisor
        .controller
        .compose_store()
        .transact(|tx| {
            Ok(crate::store::vm::compose::admit_backup(
                tx,
                "alpha",
                target,
                RequestId::parse(&key(nonce)).unwrap(),
                session.generation,
                session.wire_boot,
                now,
                |_, _| Ok(Ok(())),
            )?
            .unwrap())
        })
        .unwrap()
}

fn replay_test_backup(h: &Harness, nonce: u64) -> compose_backup::BackupIntent {
    h.supervisor()
        .controller
        .compose_store()
        .transact(|tx| {
            crate::store::vm::compose::backup_replay(
                tx,
                "alpha",
                RequestId::parse(&key(nonce)).unwrap().key,
            )
        })
        .unwrap()
        .unwrap()
}

/// Spec P2 (PR #402 review 1): a route watch that retires after the
/// dispatcher looked up its session still closes fresh Compose and backup
/// admission inside the store transaction, while replay of an existing
/// receipt keeps answering without driving guest I/O.
#[tokio::test]
async fn static_retirement_after_session_lookup_refuses_fresh_compose_and_backup_intents() {
    use crate::store::vm::compose as db;
    let mut h = Harness::start_configured(false, false, true, |fixture| {
        fixture.static_compose = true;
    })
    .await;
    let a = h.client(0).await;
    let (vm, vm_id, generation, target, _root, _managed) =
        setup_compose_backup_project(&h, &a, 6100, 64 * 1024).await;
    let (second, _) = enroll_backup_project(&h, vm_id, "calm-two", [0x62; 16], 64 * 1024);
    let boot = 6101;
    let supervisor = h.supervisor();
    let mut backup_peer = backup_test_peer(&h, vm_id, generation, boot).await;
    let store = supervisor.controller.compose_store();
    let mut compose_peer =
        attach_compose_test_peer(supervisor, store, vm_id, generation, boot).await;
    let selection = supervisor.static_selection().unwrap();
    assert!(supervisor.static_refusal().is_none());
    let before = backup_admission_op_rows(store);
    let args = |project: &str, n| json!({"vm_id":vm,"project_id":project,"request_id":key(n)});

    // Both sessions are live and admissible; the watch retires only after
    // each dispatcher sampled the selection and looked up its session.
    assert_retired_fresh_compose_and_backup_refused(
        supervisor, selection, &a, store, before, &args,
    )
    .await;

    // Existing receipts on two projects, admitted while the selection is live.
    selection.revive_fixture_network();
    let session = supervisor.compose.session(vm_id).unwrap();
    let start = compose::Mutation {
        target: target.clone(),
        kind: compose::Kind::Start,
        key: RequestId::parse(&key(6130)).unwrap(),
        release: None,
    };
    let now = supervisor.controller.compose_now().unwrap();
    let prior = store
        .transact(|tx| {
            Ok(db::admit(
                tx,
                "alpha",
                &start,
                session.generation,
                session.wire_boot,
                now,
            )?
            .unwrap())
        })
        .unwrap();
    let backup = admit_test_backup(&h, &second, 6131);
    let admitted = backup_admission_op_rows(store);

    // Replays answer from their receipts even when the watch retires
    // after the session lookup, and never drive the cached session.
    for (tool, project, n, id) in [
        ("compose_start", "calm-life", 6130, prior.id),
        ("compose_backup", "calm-two", 6131, backup.id),
    ] {
        selection.revive_fixture_network();
        supervisor
            .retire_static_after_lookup
            .store(true, Ordering::Release);
        supervisor
            .retire_static_in_admission
            .store(true, Ordering::Release);
        let replay = call(&a, tool, args(project, n)).await;
        assert_eq!(replay["operation_id"], hex::encode(id), "{tool}: {replay}");
        assert_eq!(replay["state"], "pending", "{tool}: {replay}");
        assert!(
            supervisor.static_refusal().is_some(),
            "{tool} reached the hook"
        );
        // Replay answers before the fresh admission path.
        assert!(
            supervisor
                .retire_static_in_admission
                .swap(false, Ordering::AcqRel),
            "{tool} replay entered fresh admission"
        );
    }
    assert_eq!(backup_admission_op_rows(store), admitted);
    // Neither replay drove guest I/O through the retired selection: a
    // spawned drive registers its intent before the dispatch returns.
    assert!(
        supervisor
            .lock()
            .unwrap()
            .compose_active
            .lock()
            .unwrap()
            .is_empty()
    );
    assert_no_queued_frame(&mut compose_peer).await;
    assert_no_queued_frame(&mut backup_peer).await;
    drop(a);
    h.shutdown().await.unwrap();
}

/// Spec P2 (PR #402 review 3): when the route watch retires inside the
/// backup capacity callback and capacity returns `None` (matching
/// `selected_static.rs`), retirement must win (`network_fence_unverified`)
/// and roll back preceding retry-clock advancement and orphan pruning.
/// When the watch stays live with `None` capacity, `not_ready` commits
/// normally.
#[tokio::test]
async fn static_retirement_backup_none_capacity_rolls_back_bookkeeping() {
    let mut h = Harness::start_configured(false, false, true, |fixture| {
        fixture.static_compose = true;
    })
    .await;
    let a = h.client(0).await;
    let (vm, vm_id, generation, _target, _root, _managed) =
        setup_compose_backup_project(&h, &a, 6200, 64 * 1024).await;
    let boot = 6201;
    let supervisor = h.supervisor();
    let mut backup_peer = backup_test_peer(&h, vm_id, generation, boot).await;
    let store = supervisor.controller.compose_store();
    assert!(supervisor.static_selection().is_some());
    assert!(supervisor.static_refusal().is_none());

    let high_water = || retry_clock_high_water(store);
    let op_rows = || backup_admission_op_rows(store);

    let orphan_backup_id: Id = [0xC1; 16];
    let orphan_op_id: Id = [0xC2; 16];
    store
        .transact(|tx| {
            tx.execute(
                "INSERT INTO vm_compose_backups(
                        id,operation_id,principal,vm,project,generation,boot,revision,
                        volume,database,state,host_staging_charge,guest_staging_charge,
                        retained_charge,created_ms,namespace_tracked
                     ) VALUES(?1,?2,'alpha',?3,'calm-life',?4,?5,1,
                        'data','calm-life.sqlite3','cleaned',0,0,0,?6,1)",
                rusqlite::params![orphan_backup_id, orphan_op_id, vm_id, generation, boot, UTC],
            )?;
            Ok(())
        })
        .unwrap();
    let orphan_count = || {
        store
            .read_only(|db| {
                crate::store::vm::count(
                    db,
                    "SELECT count(*) FROM vm_compose_backups WHERE id=?1",
                    [orphan_backup_id],
                )
            })
            .unwrap()
    };
    assert_eq!(orphan_count(), 1);
    let clock_before = high_water();
    let advanced_now = clock_before + 60_000;
    h.now.store(advanced_now, Ordering::Relaxed);
    *supervisor.compose_backup.capacity.lock().unwrap() = None;
    let rows_before = op_rows();

    assert_retired_and_live_backup_none_capacity(
        supervisor,
        &a,
        &vm,
        (clock_before, advanced_now, rows_before),
        &high_water,
        &orphan_count,
        &op_rows,
    )
    .await;

    assert_no_queued_frame(&mut backup_peer).await;
    drop(a);
    h.shutdown().await.unwrap();
}

/// Spec P2 (PR #402 review 3): concurrent route-watch retirement during
/// fresh Compose admission must still win and roll back preceding
/// retry-clock advancement and expired-operation pruning even when
/// `db::admit` returns a typed refusal (`NotFound`).
#[tokio::test]
async fn static_retirement_compose_typed_refusal_rolls_back_bookkeeping() {
    let mut h = Harness::start_configured(false, false, true, |fixture| {
        fixture.static_compose = true;
    })
    .await;
    let a = h.client(0).await;
    let (vm, vm_id, generation, _target, _root, _managed) =
        setup_compose_backup_project(&h, &a, 6250, 64 * 1024).await;
    let boot = 6251;
    let supervisor = h.supervisor();
    let (host_io, mut compose_peer) = tokio::io::duplex(64 * 1024);
    let (channel, ()) = tokio::join!(
        crate::vm::guest::ComposeChannel::negotiate(host_io, boot, &supervisor.cancel),
        fake_compose_hello(&mut compose_peer, boot)
    );
    let store = supervisor.controller.compose_store();
    store
        .transact(|tx| crate::store::vm::compose::register_boot(tx, vm_id, generation, boot))
        .unwrap();
    supervisor
        .compose
        .attach(
            store,
            vm_id,
            compose::Session::new(generation, channel.unwrap()),
        )
        .unwrap();
    assert!(supervisor.static_selection().is_some());
    assert!(supervisor.static_refusal().is_none());

    let high_water = || retry_clock_high_water(store);

    let expired_op_id: Id = [0xD1; 16];
    let expired_req_key: Id = [0xD2; 16];
    store
        .transact(|tx| {
            tx.execute(
                "INSERT INTO vm_compose_operations(
                        id,principal,request,vm,project,generation,boot,kind,release,
                        revision,valid_through_ms,emergency,activity_id,sent,receipt,
                        closed,secret_refs,secret_sent
                     ) VALUES(?1,'alpha',?2,?3,'calm-life',?4,?5,'start',?6,
                        1,?7,0,NULL,0,NULL,'refused','[]',0)",
                rusqlite::params![
                    expired_op_id,
                    expired_req_key,
                    vm_id,
                    generation,
                    boot,
                    [0x61u8; 16],
                    UTC
                ],
            )?;
            Ok(())
        })
        .unwrap();
    let expired_op_count = || {
        store
            .read_only(|db| {
                crate::store::vm::count(
                    db,
                    "SELECT count(*) FROM vm_compose_operations WHERE id=?1",
                    [expired_op_id],
                )
            })
            .unwrap()
    };
    assert_eq!(expired_op_count(), 1);
    let clock_before = high_water();
    let advanced_now = clock_before + 60_000;
    h.now.store(advanced_now, Ordering::Relaxed);
    let unknown_release = hex::encode([0xEEu8; 16]);

    assert_retired_and_live_compose_typed_refusal(
        supervisor,
        &a,
        &vm,
        &unknown_release,
        (clock_before, advanced_now),
        &high_water,
        &expired_op_count,
    )
    .await;

    assert_no_queued_frame(&mut compose_peer).await;
    drop(a);
    h.shutdown().await.unwrap();
}

fn backup_succeeded_response(
    id: u32,
    operation_id: String,
    project_id: String,
) -> arx_guest::compose::ComposeResponse {
    use arx_guest::compose::{
        ComposeResponse as Resp, OperationKind, OperationStage, OperationState, OperationView,
    };
    Resp::ComposeOperationState {
        id,
        operation: OperationView {
            operation_id,
            kind: OperationKind::Backup,
            project_id,
            revision: 1,
            state: OperationState::Succeeded,
            stage: OperationStage::Settled,
            failure: None,
            restored_previous: false,
        },
    }
}

async fn attach_compose_test_peer(
    supervisor: &Supervisor,
    store: &crate::store::vm::VmStore,
    vm_id: Id,
    generation: Id,
    boot: u64,
) -> DuplexStream {
    let (host_io, mut compose_peer) = tokio::io::duplex(64 * 1024);
    let (channel, ()) = tokio::join!(
        crate::vm::guest::ComposeChannel::negotiate(host_io, boot, &supervisor.cancel),
        fake_compose_hello(&mut compose_peer, boot)
    );
    supervisor
        .compose
        .attach(
            store,
            vm_id,
            compose::Session::new(generation, channel.unwrap()),
        )
        .unwrap();
    compose_peer
}

fn backup_admission_op_rows(store: &crate::store::vm::VmStore) -> [i64; 3] {
    store
        .read_only(|db| {
            Ok([
                "vm_operations",
                "vm_compose_operations",
                "vm_compose_backup_ops",
            ]
            .map(|table| {
                crate::store::vm::count(db, &format!("SELECT count(*) FROM {table}"), []).unwrap()
            }))
        })
        .unwrap()
}

fn retry_clock_high_water(store: &crate::store::vm::VmStore) -> i64 {
    store
        .read_only(|db| {
            Ok(db.query_row(
                "SELECT high_water_ms FROM vm_retry_clock WHERE singleton=1",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap()
}

async fn assert_retired_fresh_compose_and_backup_refused(
    supervisor: &Supervisor,
    selection: &crate::mcp::vm::selected_static::SelectedStatic,
    a: &Client,
    store: &crate::store::vm::VmStore,
    before: [i64; 3],
    args: &impl Fn(&str, u64) -> Value,
) {
    for (tool, n) in [("compose_start", 6120), ("compose_backup", 6121)] {
        selection.revive_fixture_network();
        supervisor
            .retire_static_after_lookup
            .store(true, Ordering::Release);
        let refused = call(a, tool, args("calm-life", n)).await;
        assert_eq!(
            refused["reason"], "network_fence_unverified",
            "{tool}: {refused}"
        );
        assert!(
            !supervisor
                .retire_static_after_lookup
                .load(Ordering::Acquire),
            "{tool} reached the hook"
        );
        assert_eq!(
            backup_admission_op_rows(store),
            before,
            "{tool} wrote a fresh intent row"
        );
    }

    // The watch retires inside fresh admission, after the first in-store
    // fence passed: inside the backup capacity callback, and once the
    // Compose admission wrote its fresh rows. The transaction rolls back.
    for (tool, n) in [("compose_start", 6122), ("compose_backup", 6123)] {
        selection.revive_fixture_network();
        supervisor
            .retire_static_in_admission
            .store(true, Ordering::Release);
        let refused = call(a, tool, args("calm-life", n)).await;
        assert_eq!(
            refused["reason"], "network_fence_unverified",
            "{tool}: {refused}"
        );
        assert!(
            !supervisor
                .retire_static_in_admission
                .load(Ordering::Acquire),
            "{tool} reached fresh admission"
        );
        assert_eq!(
            backup_admission_op_rows(store),
            before,
            "{tool} committed a fresh intent row"
        );
    }
}

async fn assert_retired_and_live_backup_none_capacity(
    supervisor: &Supervisor,
    a: &Client,
    vm: &Value,
    (clock_before, advanced_now, rows_before): (i64, i64, [i64; 3]),
    high_water: &dyn Fn() -> i64,
    orphan_count: &dyn Fn() -> i64,
    op_rows: &dyn Fn() -> [i64; 3],
) {
    let selection = supervisor.static_selection().unwrap();
    // Watch retires inside the capacity callback while capacity is `None`:
    // wire response must be `network_fence_unverified` and both the
    // retry-clock advance and orphan pruning must roll back.
    selection.revive_fixture_network();
    supervisor
        .retire_static_in_admission
        .store(true, Ordering::Release);
    let retired = call(
        a,
        "compose_backup",
        json!({"vm_id":vm,"project_id":"calm-life","request_id":key(6210)}),
    )
    .await;
    assert_eq!(
        retired["reason"], "network_fence_unverified",
        "retired backup with None capacity: {retired}"
    );
    assert!(
        !supervisor
            .retire_static_in_admission
            .load(Ordering::Acquire),
        "compose_backup did not reach capacity callback hook"
    );
    assert_eq!(
        high_water(),
        clock_before,
        "retired backup committed retry-clock advance"
    );
    assert_eq!(
        orphan_count(),
        1,
        "retired backup committed orphaned cleaned backup pruning"
    );
    assert_eq!(op_rows(), rows_before);

    // Live control: watch stays live with `capacity == None`. Must return
    // `not_ready` and commit the preceding retry-clock advance and pruning
    // (proving those mutations genuinely ran before `check_disk`).
    selection.revive_fixture_network();
    let live = call(
        a,
        "compose_backup",
        json!({"vm_id":vm,"project_id":"calm-life","request_id":key(6211)}),
    )
    .await;
    assert_eq!(
        live["reason"], "not_ready",
        "live backup with None capacity: {live}"
    );
    assert_eq!(
        high_water(),
        advanced_now,
        "live backup control did not advance retry clock"
    );
    assert_eq!(
        orphan_count(),
        0,
        "live backup control did not prune orphaned cleaned backup"
    );
    assert_eq!(op_rows(), rows_before);
}

async fn assert_retired_and_live_compose_typed_refusal(
    supervisor: &Supervisor,
    a: &Client,
    vm: &Value,
    unknown_release: &str,
    (clock_before, advanced_now): (i64, i64),
    high_water: &dyn Fn() -> i64,
    expired_op_count: &dyn Fn() -> i64,
) {
    let selection = supervisor.static_selection().unwrap();
    // Watch retires inside fresh Compose admission on a typed refusal:
    // wire response must be `network_fence_unverified` and both the
    // retry-clock advance and expired-op pruning must roll back.
    selection.revive_fixture_network();
    supervisor
        .retire_static_in_admission
        .store(true, Ordering::Release);
    let retired = call(
        a,
        "compose_deploy",
        json!({
            "vm_id": vm,
            "project_id": "calm-life",
            "release_id": unknown_release,
            "request_id": key(6260),
        }),
    )
    .await;
    assert_eq!(
        retired["reason"], "network_fence_unverified",
        "retired compose_deploy typed refusal: {retired}"
    );
    assert!(
        !supervisor
            .retire_static_in_admission
            .load(Ordering::Acquire),
        "compose_deploy did not reach admission hook"
    );
    assert_eq!(
        high_water(),
        clock_before,
        "retired compose_deploy committed retry-clock advance"
    );
    assert_eq!(
        expired_op_count(),
        1,
        "retired compose_deploy committed expired operation pruning"
    );

    // Live control: watch stays live with the same unknown `release_id`.
    // Must return `not_found` and commit both bookkeeping mutations.
    selection.revive_fixture_network();
    let live = call(
        a,
        "compose_deploy",
        json!({
            "vm_id": vm,
            "project_id": "calm-life",
            "release_id": unknown_release,
            "request_id": key(6261),
        }),
    )
    .await;
    assert_eq!(
        live["reason"], "not_found",
        "live compose_deploy unknown release: {live}"
    );
    assert_eq!(
        high_water(),
        advanced_now,
        "live compose_deploy control did not advance retry clock"
    );
    assert_eq!(
        expired_op_count(),
        0,
        "live compose_deploy control did not prune expired operation"
    );
}
