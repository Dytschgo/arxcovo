//! Installed recovery against the custody store and the durable worker journal.
use super::*;
use crate::{
    store::vm::linux_test::qualifier_anchor as anchors,
    vm::linux_storage::native::installed::InstalledStorageCustody as Custody,
};

fn current() -> Scope {
    Scope {
        boot: [0x12; 16],
        invocation: [0x21; 16],
        ..scope()
    }
}

fn journal(dir: &Path) -> (i64, i64, bool, bool, bool) {
    let db = rusqlite::Connection::open_with_flags(
        dir.join("attempts.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.query_row(
        "SELECT revision,phase,charged,cleanup,evidence FROM attempt",
        [],
        |row| {
            let evidence: String = row.get(4)?;
            let value: serde_json::Value = serde_json::from_str(&evidence).unwrap();
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                !value["boot_release_intent"].is_null(),
            ))
        },
    )
    .unwrap()
}

struct Replay<'a> {
    dir: &'a Path,
    calls: Mutex<Vec<&'static str>>,
    fail_housekeeping: bool,
    contained: AtomicBool,
}

impl<'a> Replay<'a> {
    fn new(dir: &'a Path) -> Self {
        Self {
            dir,
            calls: Mutex::default(),
            fail_housekeeping: false,
            contained: AtomicBool::new(false),
        }
    }
}

impl ActorRpc for Replay<'_> {
    fn call(
        &self,
        verb: Verb,
        header: WireScope,
        body: Vec<u8>,
        timeout: Duration,
        server: Option<&dyn JournalServer>,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        assert_eq!((verb, header), (Verb::QualifierStep, step_scope()));
        assert!(!timeout.is_zero() && timeout <= NESTED);
        let step: QStep = serde_json::from_slice(&body)?;
        let mut calls = lock(&self.calls);
        let ask = |request| {
            let bytes = server.unwrap().serve(
                &header,
                later(),
                &serde_json::to_vec(&request).unwrap(),
                vec![],
            );
            serde_json::from_slice::<StepAnswer>(&bytes).unwrap() == StepAnswer::Granted
        };
        let reply = match step.call {
            QCall::Attest => {
                calls.push("attest");
                ensure!(
                    !self.fail_housekeeping || calls.len() == 1,
                    "transport lost after settlement"
                );
                QReply::Scope(current())
            }
            QCall::Reconcile(original, current, plan) => {
                calls.push("reconcile");
                assert_eq!(step.attempt, plan.attempt);
                let (_, phase, charged, _, intent) = journal(self.dir);
                assert!(phase != 10 && charged && !intent);
                let anchor = || AnchorStep {
                    original: original.clone(),
                    current: current.clone(),
                    plan: plan.clone(),
                    holds_none: true,
                };
                assert!(
                    !ask(StepRequest::Release(anchor())),
                    "no release before intent"
                );
                QReply::Flag(ask(StepRequest::Reconcile(anchor())))
            }
            QCall::Release(original, current, plan, _) => {
                calls.push("release");
                let (_, phase, charged, _, intent) = journal(self.dir);
                if phase != 10 {
                    assert!(charged && intent);
                }
                let allowed = original.boot != current.boot
                    && ask(StepRequest::Release(AnchorStep {
                        original,
                        current,
                        plan,
                        holds_none: true,
                    }));
                QReply::Released(allowed, None)
            }
            QCall::ReadyForStart | QCall::WorkerAlive(_) => QReply::Flag(true),
            QCall::Pin(_) => QReply::Slot(([1; 16], 1)),
            QCall::Create(..) => {
                calls.push("create");
                QReply::Code(1, None)
            }
            QCall::Close(..) => QReply::Unit,
            other => panic!("unexpected leaf or peer operation {other:?}"),
        };
        Ok((Verb::Status, serde_json::to_vec(&reply)?))
    }
    fn alive(&self) -> bool {
        true
    }
    fn contain_loss(&self) -> anyhow::Result<()> {
        self.contained.store(true, Ordering::SeqCst);
        anyhow::bail!("reap unproven")
    }
    fn control(
        &self,
        _: Verb,
        _: WireScope,
        _: Vec<u8>,
        _: Duration,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        panic!("control")
    }
}

fn open<'a>(
    rpc: &'a dyn ActorRpc,
    dir: &Path,
    handle: &QualifierHandle,
) -> InstalledQualification<'a> {
    InstalledQualification::open(
        rpc,
        step_scope(),
        handle.0.clone(),
        dir,
        qualifier_capacity().unwrap(),
        later().into(),
    )
    .unwrap()
}

fn issued_plan(handle: &QualifierHandle, original: &Scope) -> Plan {
    let active = handle.0.plan().unwrap();
    let plan: Plan = serde_json::from_slice(&active.json).unwrap();
    let guard = handle.0.turnover_guard(None).unwrap();
    handle.0.writer_permit(&guard).unwrap();
    drop(
        handle
            .0
            .qualifier_assets(
                plan.attempt,
                original,
                Peer {
                    registration: [0x91; 16],
                    generation: 1 << 63,
                },
                later(),
            )
            .unwrap(),
    );
    plan
}

#[test]
fn terminal_cuts_settle_only_matching_absence_and_keep_quarantine_charged() {
    for same_boot in [false, true] {
        for quarantine in [false, true] {
            for verified in [false, true] {
                if verified && !same_boot {
                    continue;
                }
                let mut original = scope();
                if same_boot {
                    original.boot = current().boot;
                }
                let exit = verified.then(|| {
                    (
                        original.invocation,
                        std::process::Command::new("/bin/true").status().unwrap(),
                    )
                });
                Custody::with_qualifier(exit, |dir, handle, custody, store, _| {
                    let rpc = Replay::new(dir);
                    let plan = issued_plan(&handle, &original);
                    let id = plan.attempt;
                    open(&rpc, dir, &handle)
                        .supervisor
                        .seed_cut(plan, original.clone(), Some(quarantine))
                        .unwrap();
                    let before = journal(dir);
                    assert_eq!(before, (2, 10, quarantine, !quarantine, false));
                    let issued = || custody.qualifier_anchor_outstanding();
                    let result = recover_installed(&rpc, dir, later().into(), &handle, &issued);
                    if same_boot && !verified {
                        assert!(result.is_err());
                        assert_eq!(issued().unwrap(), Some(id.0));
                        assert_eq!(journal(dir), before);
                        return;
                    }
                    drop(result.unwrap().publication(&rpc).unwrap());
                    assert_eq!(issued().unwrap(), None);
                    let row = store
                        .read_only(|db| anchors::get(db, id.0))
                        .unwrap()
                        .unwrap();
                    assert_eq!(row.released_boot, Some(current().boot));
                    if quarantine {
                        assert_eq!(journal(dir), before);
                        assert_eq!(*lock(&rpc.calls), ["attest"]);
                        let active = handle.0.plan().unwrap();
                        let next: Plan = serde_json::from_slice(&active.json).unwrap();
                        let mut run = open(&rpc, dir, &handle);
                        let _bound = run.run.bind(next.attempt);
                        assert!(matches!(
                            run.supervisor.start(next, later().into()),
                            Err(Error::Capacity)
                        ));
                    } else {
                        assert_eq!(journal(dir).3, same_boot);
                        assert_eq!(*lock(&rpc.calls), ["attest", "attest", "release"]);
                    }
                });
            }
        }
    }
}

#[test]
fn terminal_identity_mismatch_precedes_any_issuer_read() {
    for column in [
        "host",
        "boot",
        "invocation",
        "claim",
        "challenge",
        "worker_generation",
        "qemu_device",
        "qemu_inode",
        "bios_device",
        "bios_inode",
    ] {
        Custody::with_qualifier(None, |dir, handle, custody, store, _| {
            let rpc = Replay::new(dir);
            let plan = issued_plan(&handle, &scope());
            let attempt = plan.attempt.0;
            open(&rpc, dir, &handle)
                .supervisor
                .seed_cut(plan, scope(), Some(false))
                .unwrap();
            store
                .transact(|db| {
                    let n = if matches!(
                        column,
                        "host" | "boot" | "invocation" | "claim" | "challenge"
                    ) {
                        16
                    } else {
                        8
                    };
                    db.execute(
                        &format!("UPDATE linux_test_qualifier_anchor_v1 SET {column}=?1"),
                        [vec![0x55_u8; n]],
                    )?;
                    Ok(())
                })
                .unwrap();
            let row = || {
                store
                    .read_only(|db| anchors::get(db, attempt))
                    .unwrap()
                    .unwrap()
            };
            let before = row();
            assert!(
                recover_installed(&rpc, dir, later().into(), &handle, &|| custody
                    .qualifier_anchor_outstanding())
                .is_err()
            );
            assert_eq!(row(), before);
            assert!(lock(&rpc.calls).is_empty(), "{column}");
        });
    }
}

#[test]
fn open_replay_is_the_only_new_boot_step_allowed_to_release_an_issued_row() {
    Custody::with_qualifier(None, |dir, handle, custody, _, _| {
        let rpc = Replay::new(dir);
        let plan = issued_plan(&handle, &scope());
        let attempt = plan.attempt;
        {
            let mut run = open(&rpc, dir, &handle);
            run.supervisor
                .seed_cut(plan.clone(), scope(), None)
                .unwrap();
            assert!(run.settle(attempt).is_err());
            assert!(lock(&rpc.calls).is_empty());
            let _bound = run.run.bind(attempt);
            let call = QCall::Release(scope(), current(), plan.clone(), None);
            let guard = run.run.guard().unwrap();
            let server = StepServer {
                call: &call,
                run: &run.run,
                guard: &guard,
                attempt,
                peer: None,
            };
            let request = StepRequest::Release(AnchorStep {
                original: scope(),
                current: current(),
                plan,
                holds_none: true,
            });
            assert_eq!(
                server.answer(&serde_json::to_vec(&request).unwrap(), later()),
                StepAnswer::Refused
            );
        }
        let issued = || custody.qualifier_anchor_outstanding();
        assert_eq!(issued().unwrap(), Some(attempt.0));
        let recovery = recover_installed(&rpc, dir, later().into(), &handle, &issued).unwrap();
        drop(recovery.publication(&rpc).unwrap());
        assert_eq!(*lock(&rpc.calls), ["attest", "reconcile", "release"]);
        assert_eq!(issued().unwrap(), None);
        let (_, phase, charged, cleanup, intent) = journal(dir);
        assert_eq!((phase, charged, cleanup, intent), (10, false, false, true));
        assert_eq!(
            open(&rpc, dir, &handle)
                .supervisor
                .receipt(attempt)
                .unwrap()
                .unwrap()
                .disposition(),
            Disposition::RecoveredRelease
        );
    });
}

#[test]
fn failed_step_four_retirement_is_not_a_deferred_housekeeping_success() {
    Custody::with_qualifier(None, |dir, handle, custody, _, _| {
        let mut rpc = Replay::new(dir);
        rpc.fail_housekeeping = true;
        let plan = issued_plan(&handle, &scope());
        open(&rpc, dir, &handle)
            .supervisor
            .seed_cut(plan, scope(), Some(false))
            .unwrap();
        let issued = || custody.qualifier_anchor_outstanding();
        let error = recover_installed(&rpc, dir, later().into(), &handle, &issued)
            .err()
            .unwrap();
        assert!(error.to_string().contains("Storage"));
        assert!(format!("{error:#}").contains("reap unproven"));
        assert!(rpc.contained.load(Ordering::SeqCst));
        assert_eq!(issued().unwrap(), None);
        assert!(journal(dir).3);
    });
}

#[test]
fn recovery_checks_empty_and_last_read_and_rechecks_publication() {
    Custody::with_qualifier(None, |dir, handle, custody, _, publish| {
        let rpc = Replay::new(dir);
        let issued = || custody.qualifier_anchor_outstanding();
        assert!(recover_installed(&rpc, dir, Instant::now(), &handle, &issued).is_err());
        assert!(!dir.join("attempts.sqlite3").exists());
        let calls = AtomicUsize::new(0);
        let cutoff = Instant::now() + Duration::from_millis(300);
        assert!(
            recover_installed(&rpc, dir, cutoff, &handle, &|| {
                if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                    std::thread::sleep(cutoff.saturating_duration_since(Instant::now()));
                }
                issued()
            })
            .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let recovery = recover_installed(&rpc, dir, later().into(), &handle, &issued).unwrap();
        publish(false);
        assert!(recovery.publication(&rpc).is_err());
    });
}

#[test]
fn delayed_flush_refuses_withdrawn_writer_and_reopens_the_charged_revision() {
    Custody::with_qualifier(None, |dir, handle, _, _, publish| {
        let rpc = Replay::new(dir);
        let active = handle.0.plan().unwrap();
        let plan: Plan = serde_json::from_slice(&active.json).unwrap();
        let id = plan.attempt;
        {
            let mut run = open(&rpc, dir, &handle);
            let _bound = run.run.bind(id);
            let _observer = run.supervisor.start(plan, later().into()).unwrap();
            assert!(run.supervisor.step().unwrap().is_none());
            assert!(lock(&rpc.calls).contains(&"create"));
            assert_eq!(journal(dir), (1, 0, true, false, false));
            publish(false);
            assert!(matches!(run.supervisor.step(), Err(Error::GateClosed)));
            assert_eq!(journal(dir), (1, 0, true, false, false));
        }
        let refused = qualify_installed(
            &rpc,
            step_scope(),
            dir,
            later().into(),
            Some(QualifierInputs::from_custody(handle.clone())),
        )
        .unwrap_err();
        assert!(refused.is::<crate::vm::linux_storage::native::installed::GateClosed>());
        publish(true);
        assert_eq!(
            open(&rpc, dir, &handle).supervisor.open_attempt().unwrap(),
            Some(id)
        );
    });
}

use crate::service::linux_test_installed::ActorSession;

#[test]
fn authenticated_pin_delivers_one_committed_enrollment_and_no_partial_retry() {
    use rustix::fs::{OFlags, fcntl_getfl, fstat};
    use sha2::{Digest as _, Sha256};
    use std::io::{Seek, SeekFrom};
    Custody::with_qualifier(None, |_, handle, _, store, _| {
        let active = handle.0.plan().unwrap();
        let plan: Plan = serde_json::from_slice(&active.json).unwrap();
        let run = Run::open(handle.0.clone(), later().into()).unwrap();
        *lock(&run.attested) = Some(current());
        let guard = run.guard().unwrap();
        let call = QCall::Pin(plan.clone());
        let server = StepServer {
            run: &run,
            guard: &guard,
            call: &call,
            attempt: plan.attempt,
            peer: Some(Peer {
                registration: [9; 16],
                generation: 1 << 63,
            }),
        };
        let (session, channel) = ActorSession::records_fixture([2; 16]);
        std::thread::scope(|threads| {
            let actor = threads.spawn(|| {
                let frame = channel.next_request().unwrap().unwrap();
                assert_eq!(frame.scope, step_scope());
                let step: QStep = serde_json::from_slice(&frame.body).unwrap();
                let QCall::Pin(requested) = step.call else {
                    panic!("pin")
                };
                let assets = ActorQualifier::receive_assets(&channel, &requested).unwrap();
                let row = store
                    .read_only(|db| anchors::get(db, requested.attempt.0))
                    .unwrap()
                    .unwrap();
                assert_eq!(row.released_boot, None);
                for (asset, key) in [
                    (&assets.qemu, row.qemu),
                    (&assets.bios, row.bios),
                    (&assets.bootstrap, row.bootstrap),
                ] {
                    let stat = fstat(&asset.file).unwrap();
                    assert_eq!((stat.st_dev, stat.st_ino), key);
                    assert_eq!(
                        fcntl_getfl(&asset.file).unwrap() & OFlags::ACCMODE,
                        OFlags::RDONLY
                    );
                    assert_eq!((&asset.file).stream_position().unwrap(), 0);
                    assert_eq!(
                        (&asset.file).seek(SeekFrom::End(0)).unwrap(),
                        asset.pin.size
                    );
                }
                assert_eq!(assets.runtime_generation, requested.runtime_generation);
                assert_eq!(assets.firmware_generation, requested.firmware_generation);
                assert_eq!(assets.qemu_closure, requested.qemu.sha256);
                assert_eq!(assets.bios.pin.sha256, requested.bios.sha256);
                assert_eq!(assets.qemu.verity_sha256, requested.qemu.verity_sha256);
                assert_eq!(assets.bios.verity_sha256, requested.bios.verity_sha256);
                let bytes = b"\x7fELF fixture static bootstrap image";
                assert_eq!(
                    assets.bootstrap_closure,
                    <[u8; 32]>::from(Sha256::digest(bytes))
                );
                assert_eq!(assets.bootstrap.pin.sha256, assets.bootstrap_closure);
                assert_eq!(
                    assets.bootstrap.verity_sha256,
                    <[u8; 32]>::from(
                        Sha256::new_with_prefix(b"arxcovo-test-verity\0")
                            .chain_update(bytes)
                            .finalize()
                    )
                );
                assert_eq!(
                    assets.distribution.pin().distribution,
                    crate::vm::qemu_distribution::test_linux_distribution()
                        .pin()
                        .distribution
                );
                assert!(ActorQualifier::receive_assets(&channel, &requested).is_err());
                channel.reply(&frame, Verb::Status, vec![1]).unwrap();
            });
            let body = serde_json::to_vec(&QStepRef {
                attempt: plan.attempt,
                call: &call,
            })
            .unwrap();
            assert_eq!(
                session
                    .call(
                        Verb::QualifierStep,
                        step_scope(),
                        body,
                        NESTED,
                        Some(&server)
                    )
                    .unwrap()
                    .1,
                [1]
            );
            actor.join().unwrap();
        });
    });
}

#[test]
fn authenticated_nested_lane_refuses_revision_and_authority_substitution() {
    for revision in [None, Some(2)] {
        let (service, channel) = ActorSession::records_fixture([2; 16]);
        let fake = Arc::new(Fake::default());
        let run = Run::open(fake.clone(), later().into()).unwrap();
        let _bound = run.bind_open(A);
        *lock(&run.attested) = Some(scope());
        let actor = std::thread::spawn(move || {
            let frame = channel.next_request().unwrap().unwrap();
            if revision.is_some() {
                let permit = serde_json::to_vec(&StepRequest::Permit).unwrap();
                assert!(channel.journal(revision, permit, &[]).is_err());
                return;
            }
            assert!(
                channel
                    .qualifier_media(serde_json::to_vec(&AssetRequest { attempt: A }).unwrap())
                    .is_err()
            );
            for mutation in 0..4 {
                let mut step = AnchorStep {
                    original: scope(),
                    current: scope(),
                    plan: plan(A),
                    holds_none: true,
                };
                match mutation {
                    0 => step.original.invocation[0] ^= 1,
                    1 => step.current.boot[0] ^= 1,
                    2 => step.plan.claim[0] ^= 1,
                    _ => {}
                }
                let request = if mutation == 3 {
                    StepRequest::Release(step)
                } else {
                    StepRequest::Reconcile(step)
                };
                let bytes = channel
                    .journal(None, serde_json::to_vec(&request).unwrap(), &[])
                    .unwrap();
                assert_eq!(
                    serde_json::from_slice::<StepAnswer>(&bytes).unwrap(),
                    StepAnswer::Refused
                );
            }
            channel
                .reply(
                    &frame,
                    Verb::Status,
                    serde_json::to_vec(&QReply::Flag(false)).unwrap(),
                )
                .unwrap();
        });
        let host = RemoteQualifierHost::new(&*service, step_scope(), run.clone());
        let result = host.q(&QCall::Reconcile(scope(), scope(), plan(A)));
        if revision.is_some() {
            assert_eq!(fake.writer_checks.load(Ordering::SeqCst), 0);
            assert!(result.is_none());
        } else {
            assert!(matches!(result, Some(QReply::Flag(false))));
        }
        drop(host);
        drop(service);
        actor.join().unwrap();
        assert_eq!(fake.assets.load(Ordering::SeqCst), 0);
        assert!(lock(&fake.anchors).is_empty());
    }
}

#[test]
fn paused_permitted_update_defers_clear_until_the_original_commit_exits() {
    Custody::with_qualifier(None, |dir, handle, custody, _, _| {
        let rpc = Replay::new(dir);
        let mut run = open(&rpc, dir, &handle);
        let active = handle.0.plan().unwrap();
        let plan: Plan = serde_json::from_slice(&active.json).unwrap();
        let _bound = run.run.bind(plan.attempt);
        let _observer = run.supervisor.start(plan, later().into()).unwrap();
        run.supervisor.step().unwrap();
        assert_eq!(journal(dir), (1, 0, true, false, false));
        let (send, done) = std::sync::mpsc::channel();
        run.supervisor.pause_update(custody.defer_at_commit(send));
        run.supervisor.step().unwrap();
        assert_eq!(journal(dir), (2, 7, true, false, false));
        assert!(done.recv_timeout(NESTED).unwrap().contains("completed"));
        assert!(matches!(run.supervisor.step(), Err(Error::GateClosed)));
    });
}

struct GateRpc<'a> {
    custody: &'a Custody,
    turn: Mutex<Option<std::thread::JoinHandle<()>>>,
    withdraw: &'a (dyn Fn(bool) + Sync),
    calls: AtomicUsize,
    delay: bool,
}

impl ActorRpc for GateRpc<'_> {
    fn call(
        &self,
        _: Verb,
        _: WireScope,
        body: Vec<u8>,
        timeout: Duration,
        _: Option<&dyn JournalServer>,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        let step: QStep = serde_json::from_slice(&body)?;
        assert_eq!(step.attempt, A);
        self.calls.fetch_add(1, Ordering::SeqCst);
        let answer = match step.call {
            QCall::Pin(plan) => {
                assert_eq!(plan.attempt, A);
                *lock(&self.turn) = Some(self.custody.wait_for_turn());
                QReply::Slot(([0x71; 16], 42))
            }
            QCall::Qualified(A, Disposition::Qualified) => {
                if self.delay {
                    assert!(timeout <= Duration::from_millis(250));
                    std::thread::sleep(timeout + Duration::from_millis(1));
                } else {
                    (self.withdraw)(false);
                }
                QReply::Unit
            }
            other => panic!("unexpected {other:?}"),
        };
        Ok((Verb::Status, serde_json::to_vec(&answer)?))
    }
    fn alive(&self) -> bool {
        true
    }
    fn control(
        &self,
        _: Verb,
        _: WireScope,
        _: Vec<u8>,
        _: Duration,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        panic!("control")
    }
}

#[test]
fn waiting_writer_preserves_pin_and_qualified_rejects_turnover_or_late_success() {
    for mode in ["before", "during", "late"] {
        Custody::with_qualifier(None, |dir, handle, custody, _, publish| {
            let rpc = GateRpc {
                custody,
                turn: Mutex::default(),
                withdraw: publish,
                calls: AtomicUsize::new(0),
                delay: mode == "late",
            };
            let cutoff = Instant::now()
                + if rpc.delay {
                    Duration::from_millis(250)
                } else {
                    NESTED
                };
            let run = InstalledQualification::open(
                &rpc,
                step_scope(),
                handle.0.clone(),
                dir,
                qualifier_capacity().unwrap(),
                cutoff,
            )
            .unwrap();
            let _bound = run.run.bind(A);
            let mut host = RemoteQualifierHost::new(&rpc, step_scope(), run.run.clone());
            let slot = host.pin_assets(&plan(A)).unwrap();
            assert_eq!(slot.0, ([0x71; 16], 42));
            lock(&rpc.turn).take().unwrap().join().unwrap();
            if mode == "before" {
                publish(false);
            }
            let error = run.confirm(A).unwrap_err();
            assert_eq!(
                error,
                if rpc.delay {
                    Error::Stale
                } else {
                    Error::GateClosed
                }
            );
            assert_eq!(
                rpc.calls.load(Ordering::SeqCst),
                if mode == "before" { 1 } else { 2 }
            );
        });
    }
}

struct FaultyMedia<'a> {
    inner: &'a dyn JournalServer,
    fault: &'static str,
}

impl JournalServer for FaultyMedia<'_> {
    fn evidence(
        &self,
        outer: &Frame,
        request: &Frame,
        cutoff: std::time::Instant,
        deliver: &mut dyn FnMut(Vec<u8>, Vec<OwnedFd>),
    ) {
        self.inner
            .evidence(outer, request, cutoff, &mut |body, mut rights| {
                assert_eq!(rights.len(), 3);
                match self.fault {
                    "missing" => drop(rights.pop().unwrap()),
                    "extra" => rights.push(rights[0].try_clone().unwrap()),
                    "order" => rights.swap(1, 2),
                    _ => panic!("invalid scope reached custody"),
                }
                deliver(body, rights);
            });
    }
    fn serve(&self, _: &WireScope, _: std::time::Instant, _: &[u8], _: Vec<OwnedFd>) -> Vec<u8> {
        panic!("unexpected journal")
    }
}

#[test]
fn malformed_media_cannot_be_enrolled_or_retried_as_a_partial_transfer() {
    for fault in ["missing", "extra", "order", "scope"] {
        Custody::with_qualifier(None, |_, handle, custody, _, _| {
            let active = handle.0.plan().unwrap();
            let plan: Plan = serde_json::from_slice(&active.json).unwrap();
            let run = Run::open(handle.0.clone(), later().into()).unwrap();
            *lock(&run.attested) = Some(current());
            let guard = run.guard().unwrap();
            let call = QCall::Pin(plan.clone());
            let server = StepServer {
                run: &run,
                guard: &guard,
                call: &call,
                attempt: plan.attempt,
                peer: Some(Peer {
                    registration: [9; 16],
                    generation: 42,
                }),
            };
            let (session, channel) = ActorSession::records_fixture([2; 16]);
            let mut header = step_scope();
            if fault == "scope" {
                header.expected_revision = 2;
            }
            std::thread::scope(|threads| {
                let actor = threads.spawn(|| {
                    let frame = channel.next_request().unwrap().unwrap();
                    assert!(ActorQualifier::receive_assets(&channel, &plan).is_err());
                    channel.reply(&frame, Verb::Status, vec![0]).unwrap();
                });
                let body = serde_json::to_vec(&QStepRef {
                    attempt: plan.attempt,
                    call: &call,
                })
                .unwrap();
                let media = FaultyMedia {
                    inner: &server,
                    fault,
                };
                assert_eq!(
                    session
                        .call(Verb::QualifierStep, header, body, NESTED, Some(&media))
                        .unwrap()
                        .1,
                    [0]
                );
                actor.join().unwrap();
            });
            assert_eq!(
                custody.qualifier_anchor_outstanding().unwrap(),
                (fault != "scope").then_some(plan.attempt.0)
            );
        });
    }
}

#[test]
fn prior_boot_replay_preserves_every_wide_identity_and_issuance_column() {
    for (wide, other) in [(1_u64 << 63, u64::MAX - 1), (u64::MAX - 1, 1_u64 << 63)] {
        Custody::with_qualifier(None, |dir, handle, custody, store, _| {
            let rpc = Replay::new(dir);
            let mut plan = plan(A);
            plan.worker_generation = wide;
            plan.qemu.file = FileKey {
                device: wide,
                inode: wide,
            };
            plan.bios.file = FileKey {
                device: other,
                inode: wide,
            };
            let original = scope();
            let mut expected = anchors::QualifierAnchor {
                attempt: A.0,
                host: original.host,
                boot: original.boot,
                invocation: original.invocation,
                claim: plan.claim,
                challenge: plan.challenge,
                worker_generation: wide,
                qemu: (wide, wide),
                bios: (other, wide),
                bootstrap: (wide, wide),
                peer_registration: [9; 16],
                peer_generation: wide,
                writer_journal: [7; 32],
                writer_binding: [8; 32],
                writer_epoch: wide,
                released_boot: None,
            };
            store.transact(|db| anchors::issue(db, &expected)).unwrap();
            open(&rpc, dir, &handle)
                .supervisor
                .seed_cut(plan, original, None)
                .unwrap();
            let recovery = recover_installed(&rpc, dir, later().into(), &handle, &|| {
                custody.qualifier_anchor_outstanding()
            })
            .unwrap();
            let _guard = recovery.publication(&rpc).unwrap();
            expected.released_boot = Some(current().boot);
            assert_eq!(
                store.read_only(|db| anchors::get(db, A.0)).unwrap(),
                Some(expected)
            );
            assert_eq!(*lock(&rpc.calls), ["attest", "reconcile", "release"]);
            assert!(!journal(dir).2);
        });
    }
}

#[test]
fn unproven_retirement_before_open_replay_keeps_the_charge_and_issued_row() {
    Custody::with_qualifier(None, |dir, handle, custody, _, _| {
        let mut rpc = Replay::new(dir);
        rpc.fail_housekeeping = true;
        let plan = issued_plan(&handle, &scope());
        let attempt = plan.attempt;
        open(&rpc, dir, &handle)
            .supervisor
            .seed_cut(plan, scope(), None)
            .unwrap();
        let issued = || custody.qualifier_anchor_outstanding();
        lock(&rpc.calls).push("lost");
        assert!(recover_installed(&rpc, dir, later().into(), &handle, &issued).is_err());
        assert!(rpc.contained.load(Ordering::SeqCst));
        assert!(journal(dir).2);
        assert_eq!(issued().unwrap(), Some(attempt.0));
        assert_eq!(*lock(&rpc.calls), ["lost", "attest"]);
    });
}

// Keep the actual outstanding row and journal charge live while the session
// fixture races the supervisor's retirement against a second closer.
pub(crate) fn with_peer_charge(
    registration: [u8; 16],
    generation: u64,
    test: impl FnOnce(&dyn Fn() -> bool),
) {
    Custody::with_qualifier(None, |dir, handle, custody, _, _| {
        let active = handle.0.plan().unwrap();
        let plan: Plan = serde_json::from_slice(&active.json).unwrap();
        let original = current();
        let peer = Peer {
            registration,
            generation,
        };
        let rpc = Replay::new(dir);
        open(&rpc, dir, &handle)
            .supervisor
            .seed_cut(plan.clone(), original.clone(), None)
            .unwrap();
        let _guard = handle.0.turnover_guard(None).unwrap();
        drop(
            handle
                .0
                .qualifier_assets(plan.attempt, &original, peer, later())
                .unwrap(),
        );
        test(&|| {
            assert!(journal(dir).2);
            let result = handle.0.reconcile_anchors(
                &original,
                &original,
                &plan,
                AnchorRoute::Step {
                    peer: None,
                    holds_none: false,
                    open_replay: false,
                },
            );
            assert_eq!(
                custody.qualifier_anchor_outstanding().unwrap(),
                Some(plan.attempt.0)
            );
            result.is_ok()
        });
    });
}
