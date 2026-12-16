//! Real Tx 1 and Tx 2, with a sequenced helper peer and sealed descriptor inputs.
#![forbid(unsafe_code)]

mod live_turnover;
mod restart;
mod withdrawal;

use super::super::super::journal::tests::candidate;
use super::super::{
    Activation, GuestLedger, PairedClock, SessionManager, SessionSlot, WriterBinding, WriterEpoch,
    WriterLink, epoch_digest,
    helper::{fixture, media::Inputs},
};
use super::*;
use crate::{
    service::linux_test_installed::{clock::KernelClock, runtime::CloneGrant},
    store::vm::count,
    vm::{
        InstalledCreateAdmission, InstalledCreateRequest, Status,
        installed_linux_tests::Setup,
        linux_preparation::{Checkpoint, ObjectIdentity, PreparationLeaf},
        linux_storage::native::{lease::tests::assignment, sweep::fixture::Fixture},
        paths::ArtifactPin,
    },
};
use rustix::fs::{self, MemfdFlags, SealFlags};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    fs::File,
    io::Write,
    os::fd::{AsRawFd, OwnedFd},
    time::{Duration, UNIX_EPOCH},
};

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn pin(bytes: &[u8]) -> ArtifactPin {
    ArtifactPin {
        size: bytes.len().try_into().unwrap(),
        sha256: Sha256::digest(bytes).into(),
    }
}

fn sealed(bytes: &[u8]) -> Result<OwnedFd> {
    let mut file = File::from(fs::memfd_create(
        c"clone-input",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    file.write_all(bytes)?;
    fs::fcntl_add_seals(
        &file,
        SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL,
    )?;
    Ok(fs::open(
        format!("/proc/self/fd/{}", file.as_raw_fd()),
        fs::OFlags::RDONLY | fs::OFlags::CLOEXEC,
        fs::Mode::empty(),
    )?)
}

fn media(golden: [ArtifactPin; 2], backing: &str) -> Result<Inputs> {
    let mut disk = vec![0; 65_536];
    disk[..4].copy_from_slice(b"QFI\xfb");
    for (offset, value) in [
        (4, 3u32),
        (16, backing.len().try_into()?),
        (20, 16),
        (96, 4),
        (100, 104),
        (104, 0xe279_2aca),
        (108, 5),
    ] {
        disk[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }
    disk[8..16].copy_from_slice(&128u64.to_be_bytes());
    disk[24..32].copy_from_slice(&(1u64 << 30).to_be_bytes());
    disk[112..117].copy_from_slice(b"qcow2");
    disk[128..128 + backing.len()].copy_from_slice(backing.as_bytes());
    let data: [&[u8]; 3] = [b"sealed-seed", &[3; 2048], &disk];
    let [seed, vars, disk] = data.map(sealed);
    Ok(Inputs {
        golden,
        pins: data.map(pin),
        files: [seed?, vars?, disk?],
    })
}

struct Manager {
    scope: ClaimScope,
    store: Arc<VmStore>,
    inputs: Cell<Option<Inputs>>,
    binds: Cell<u32>,
    refuse_bind: bool,
}

impl SessionManager for Manager {
    fn start(&self, _: Target, _: Option<Activation>, _: Instant) -> Result<WriterLink> {
        panic!("unexpected turnover")
    }
    fn bind(&self, _: &WriterLink, _: Activation, _: Instant) -> Result<()> {
        panic!("unexpected activation")
    }
    fn drain(&self, _: WriterLink, _: Instant) -> Result<()> {
        Ok(())
    }
    fn claim_scope(&self, _: u8, _: Instant) -> Result<Option<ClaimScope>> {
        Ok(Some(self.scope))
    }
    fn bind_clone(
        &self,
        _: &WriterLink,
        active: &Activation,
        claim: Allocation,
        _: Instant,
    ) -> Result<()> {
        self.binds.set(self.binds.get() + 1);
        // A second transaction here would deadlock if setup ran under the VM mutex.
        self.store.transact(|db| {
            let record =
                SupervisorJournal(&self.store).current(StorageTx::within(db), active.lease)?;
            assert_eq!(record.pin.assignment.allocation, Some(claim));
            assert_eq!(record.bound_writer_epoch, Some(active.epoch));
            assert_eq!(record.pin.generation, active.generation);
            assert_eq!(record.pin.assignment.scope, self.scope);
            Ok(())
        })?;
        ensure!(!self.refuse_bind, UNCONFIRMED);
        Ok(())
    }
    fn media(&self, _: &WriterLink, _: &Activation, _: Allocation, _: Instant) -> Result<Inputs> {
        self.inputs.take().ok_or_else(|| UNCONFIRMED.into())
    }
}

fn open(setup: &Setup) -> Result<(InstalledCreateRequest, Session, Arc<VmStore>)> {
    let store = setup.ctrl.share_native_store();
    GuestLedger::open_private(&store).map_err(|_| UNCONFIRMED)?;
    let mut request = setup.request([51; 16], 52);
    request.golden.1[1].pin = pin(&[3; 2048]);
    let mut a = assignment();
    a.limits.bytes = 4 << 30;
    let mut grant = candidate(a, 50, 1);
    grant.facts.live_inodes = a.scope.baseline_objects;
    grant.facts.peak.charged_bytes = request.disk.total().unwrap();
    let epoch = WriterEpoch {
        binding: a.enrollment.binding,
        number: 1,
    };
    let binding = WriterBinding {
        identity: epoch_digest(epoch),
        epoch,
        journal: a.enrollment.journal,
        boot: a.enrollment.boot,
    };
    store.transact(|db| {
        db.execute(
            "UPDATE vm_templates SET vars_digest=?1 WHERE id=?2",
            params![request.golden.1[1].pin.sha256, request.template_id],
        )?;
        db.execute(
            "UPDATE vm_artifacts SET content_digest=?1 WHERE role='vars'",
            [request.golden.1[1].pin.sha256],
        )?;
        db.execute(
            "INSERT INTO linux_test_writer_v1 VALUES(1,?1,?2,?3,1)",
            params![binding.journal, binding.boot, epoch.binding],
        )?;
        SupervisorJournal(&store).grant(StorageTx::within(db), &a, grant)?;
        Ok(())
    })?;
    let session = Session {
        binding,
        target: Target {
            scope: a.scope,
            allocation: None,
        },
        activation: Activation {
            epoch: 1,
            lease: grant.pin.lease,
            generation: 1,
            previous_boot: None,
            cleanup: None,
        },
    };
    Ok((request, session, store))
}

fn input(store: &Arc<VmStore>, request: &InstalledCreateRequest) -> Input {
    Input {
        store: store.clone(),
        disk: request.disk,
        golden: request.golden,
    }
}

#[test]
fn unbound_or_disconnected_custody_cannot_issue_a_create_session() -> Result<()> {
    let setup = Setup::open()?;
    let store = setup.ctrl.share_native_store();
    let request = setup.request([51; 16], 52);
    for epoch in [None, Some(1)] {
        let custody =
            super::super::super::InstalledStorageCustody::ledger_fixture(store.clone(), epoch);
        assert!(
            custody
                .create_session(&request, CreateAuthority::Fixture)
                .is_err()
        );
        assert!(store.storage_admission().is_ok());
    }
    Ok(())
}

#[test]
fn tx1_rejects_epoch_lease_scope_capacity_and_late_revocation_without_rows() -> Result<()> {
    for change in ["epoch", "lease", "scope", "capacity", "revoke"] {
        let setup = Setup::open()?;
        let (mut request, session, store) = open(&setup)?;
        let published = PublishedWriter::bootstrapped(
            session.binding,
            super::super::WriterHealth::of_pid(rustix::process::getpid())?,
        )?;
        let record =
            SupervisorJournal(&store).current(StorageTx::open(), session.activation.lease)?;
        let admission = Admission::new(
            input(&store, &request),
            published,
            &session,
            &record,
            store.storage_admission()?,
        );
        let sql = match change {
            "epoch" => "UPDATE linux_test_writer_v1 SET epoch=2",
            "lease" => "UPDATE linux_test_grant_v1 SET lease=randomblob(16)",
            "scope" => "UPDATE linux_test_grant_v1 SET scope_gid=scope_gid+1",
            "capacity" => {
                request.host.capacity = None;
                ""
            }
            _ => "",
        };
        store.transact(|db| Ok(db.execute_batch(sql)?))?;
        let result = setup
            .ctrl
            .installed_admit_create(&setup.scope, &request, &admission, |db| {
                if change == "revoke"
                    && count(db, "SELECT count(*) FROM installed_linux_outbox", []).unwrap() > 0
                {
                    Err(Refusal::Shutdown)
                } else {
                    Ok(())
                }
            });
        assert!(!matches!(result, Ok(Ok(_))), "{change}");
        store.read_only(|db| {
            assert_eq!(count(db, "SELECT (SELECT count(*) FROM vm_operations)+(SELECT count(*) FROM activity)
                +(SELECT count(*) FROM vm_instances)+(SELECT count(*) FROM vm_disk_claims)
                +(SELECT count(*) FROM linux_test_scope_v1)+(SELECT count(*) FROM linux_test_preparation_v1)
                +(SELECT count(*) FROM linux_test_allocation_v1)+(SELECT count(*) FROM installed_linux_outbox)
                +(SELECT count(*) FROM linux_test_grant_v1 WHERE alloc_operation IS NOT NULL OR bound_writer_epoch IS NOT NULL)", [])?, 0, "{change}");
            Ok(())
        })?;
    }
    Ok(())
}

fn helper_reply(work: &Work) -> Reply {
    let id = |tag| ObjectIdentity {
        volume: 7,
        file: [tag; 16],
        created: UNIX_EPOCH + Duration::from_secs(1_730_000_000),
    };
    let (checkpoint, tag) = match work.effect {
        Effect::InspectProbe { .. } | Effect::FinishPrepared => return Reply::Complete,
        Effect::InspectPreparationRoot => (Checkpoint::Root(id(61)), 32),
        Effect::CreatePreparedSlot => (Checkpoint::Slot(id(62)), 62),
        Effect::CreatePreparedLeaf { role, .. } => {
            let n = match role {
                PreparationLeaf::Seed => 63,
                PreparationLeaf::Vars => 64,
                PreparationLeaf::Disk => 65,
            };
            (Checkpoint::Leaf(role, id(n)), n)
        }
        _ => panic!("unexpected staging effect"),
    };
    Reply::Member {
        checkpoint,
        incarnation: [tag; 16],
    }
}

fn start_peer(
    worker: fixture::Writer,
    peer_store: Arc<VmStore>,
    lost: bool,
) -> std::thread::JoinHandle<Result<()>> {
    std::thread::spawn(move || {
        worker.serve_interruptible(deadline(), |work, _, _| {
            // The helper can take the store between authorization and confirmation.
            peer_store.transact(|db| {
                if let Some(readback) = &work.prepared {
                    let confirmed = count(
                        db,
                        "SELECT (root IS NOT NULL)+(slot IS NOT NULL)+(seed IS NOT NULL)
                        +(vars IS NOT NULL)+(disk IS NOT NULL) FROM linux_test_preparation_v1",
                        [],
                    )?;
                    assert_eq!(usize::try_from(confirmed)?, readback.members.len());
                }
                Ok(())
            })?;
            if lost && matches!(work.effect, Effect::CreatePreparedSlot) {
                return Ok(None);
            }
            Ok(Some(helper_reply(&work)))
        })
    })
}

fn verify_outcome(
    setup: &Setup,
    admission: &Admission,
    plan: &InstalledCreatePlan,
    claim: Allocation,
    result: Result<PreparedCloneCustody>,
    fault: &str,
) -> Result<()> {
    let store = &*admission.input.store;
    let op = plan.operation.id;
    if matches!(fault, "bind" | "stage") {
        assert!(result.is_err());
    } else {
        let mut proof = result?;
        match fault {
            "proof" => proof.seed.sha256 = [42; 32],
            "superseded" => {
                let mut a = assignment();
                a.allocation = Some(claim);
                SupervisorJournal(store).grant(StorageTx::open(), &a, candidate(a, 55, 2))?;
            }
            _ => store.transact(|db| {
                Ok(db.execute_batch(match fault {
                    "epoch" => "UPDATE linux_test_writer_v1 SET epoch=2",
                    "checkpoint" => "UPDATE linux_test_preparation_v1 SET vars=seed",
                    "recovery" => "UPDATE linux_test_allocation_v1 SET recovering=1",
                    _ => "",
                })?)
            })?,
        }
        let published_result = setup.ctrl.installed_publish_create_guarded(
            &setup.scope,
            plan,
            &proof,
            admission,
            |_| {
                if fault == "release" {
                    Err(Refusal::QualificationMissing)
                } else {
                    Ok(())
                }
            },
        );
        if fault == "success" {
            assert_eq!(published_result?.unwrap().0, Status::Succeeded);
            admission.published();
        } else {
            assert!(!matches!(published_result, Ok(Ok(_))), "{fault}");
        }
    }
    if fault != "success" {
        setup.ctrl.installed_fail_create(plan, None, false, None)?;
    }
    store.read_only(|db| {
        let expected = if fault == "success" { "prepared" } else { "preparing" };
        assert_eq!(count(db, "SELECT count(*) FROM linux_test_allocation_v1 a JOIN vm_disk_claims c
            ON c.vm=a.vm AND c.activity_id=a.activity_id JOIN linux_test_preparation_v1 p ON p.scope_id=a.scope_id
            WHERE a.operation=?1 AND a.held_generation=?2 AND a.state=?3 AND c.persistent+c.staging=?4
            AND (p.root IS NOT NULL)=?5 AND (p.disk IS NOT NULL)=?6",
            params![op, claim.generation, expected, plan.disk.total(), fault != "bind", !matches!(fault, "bind" | "stage")])?, 1, "{fault}");
        assert_eq!(count(db, "SELECT count(*) FROM linux_test_clone_origin", [])?, i64::from(fault == "success"));
        Ok(())
    })?;
    Ok(())
}

fn exercise(fault: &str) -> Result<()> {
    let setup = Setup::open()?;
    let (request, mut session, store) = open(&setup)?;
    let mut fixture_host = Fixture::new();
    let enrollment = &mut fixture_host.enrollment;
    enrollment.golden_pins = request.golden.1.map(|e| e.pin);
    let scope = session.target.scope;
    let manager = Manager {
        scope,
        store: store.clone(),
        binds: Cell::new(0),
        refuse_bind: fault == "bind",
        inputs: Cell::new(Some(media(
            enrollment.golden_pins,
            enrollment
                .golden_disk_path(request.golden.0.disk.key)
                .to_str()
                .unwrap(),
        )?)),
    };
    let (link, worker) = fixture::pair(scope, session.activation);
    let published = PublishedWriter::bootstrapped(session.binding, link.health())?;
    let lost = fault == "stage";
    let peer = start_peer(worker, store.clone(), lost);
    fixture::connect(&link, session.activation, deadline())?;
    let clock = PairedClock::open(Box::new(KernelClock))?;
    let mut custody = Custody {
        store: &store,
        owner: 1000,
        probe: ClaimScope {
            id: [71; 16],
            gid: 2021,
            anchor: [72; 16],
            ..scope
        },
        enrollment,
        manager: &manager,
        slot: SessionSlot::default(),
        published: &published,
        installed: Some((&setup.scope, &clock)),
    };
    custody.slot.select(
        &store,
        session.target,
        WriterLink::check,
        |_| Ok(()),
        || Ok(link),
    )?;
    let admission = custody.admit(
        &mut session,
        input(&store, &request),
        &CreateAuthority::Fixture,
        deadline(),
    )?;
    assert!(store.storage_admission().is_err());
    let admit = || {
        setup
            .ctrl
            .installed_admit_create(&setup.scope, &request, &*admission, |_| Ok(()))
    };
    let InstalledCreateAdmission::Fresh(plan) = admit()?.unwrap() else {
        panic!("fresh create")
    };
    let vm = plan.owned_vm.vm_id;
    let op = plan.operation.id;
    let claim = store.read_only(|db| admission.committed(db, &plan))?;
    assert_ne!(claim.key, claim.vars);
    assert!(matches!(admit()?, Ok(InstalledCreateAdmission::Existing(prior, _)) if prior.id == op));
    assert_eq!(
        setup
            .ctrl
            .installed_create_preflight(&setup.scope, &request, |_| Ok(()))?,
        Ok(Some((op, Some(plan.expires_ms))))
    );
    let grants: CloneGrantSource = Arc::new(move || Some(CloneGrant::fixture(vm, op).0));
    let result = custody.prepare_installed(&mut session, &admission, &plan, &grants, deadline());
    assert_eq!(manager.binds.get(), 1);
    verify_outcome(&setup, &admission, &plan, claim, result, fault)?;
    drop(admission);
    assert_eq!(published.get().is_ok(), fault == "success");
    assert!(store.storage_admission().is_ok());
    custody
        .slot
        .retire(|link| manager.drain(link, deadline()))?;
    let completed = peer.join().unwrap();
    if !lost {
        completed?;
    }
    Ok(())
}

#[test]
fn production_admission_stages_once_and_publishes_atomically() -> Result<()> {
    exercise("success")
}

#[test]
fn unlocked_setup_or_stage_failure_preserves_the_charge_and_confirmed_prefix() -> Result<()> {
    exercise("bind")?;
    exercise("stage")
}

#[test]
fn tx2_refuses_stale_authority_changed_checkpoints_and_unsealed_evidence() -> Result<()> {
    for fault in [
        "epoch",
        "superseded",
        "checkpoint",
        "proof",
        "recovery",
        "release",
    ] {
        exercise(fault)?;
    }
    Ok(())
}
