use super::super::super::{ProbePins, QualificationRequest, journal::tests::candidate};
use super::*;
use crate::{
    service::{
        application::tests::private_temp,
        linux_test_installed::{
            InstalledLinuxSelection, Preparation, clock::KernelClock, release::ReleaseGate,
        },
    },
    store::vm::linux_test::qualification::{self as ledger, Phase},
    vm::{
        Capacity, HostObservation, Resources, installed_linux_tests::Setup,
        linux_installed::CatalogBinding, linux_storage::native::lease::tests::assignment,
    },
};
use helper::{
    effect_wire::{Effect, ProbeCheck, Reply},
    fixture,
};
use std::{
    cell::{Cell, RefCell},
    thread,
};

mod reopen;
mod writer_pin;

enum Disconnect {
    Before(Effect),
    After(Effect),
    PartialWrite,
    AfterUnlink,
}

#[derive(Default)]
struct Media {
    staged: bool,
    named: bool,
    bytes: u64,
    effects: Vec<Effect>,
    disconnect: Option<Disconnect>,
    residual_bytes: u64,
    unlinks: usize,
    syncs: usize,
}

struct ProbeManager {
    assignment: Assignment,
    pins: ProbePins,
    pending: RefCell<Option<fixture::Writer>>,
    worker: RefCell<Option<thread::JoinHandle<Result<()>>>>,
    media: Arc<Mutex<Media>>,
    before_confirmation: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
    before_unassigned_start: Option<Box<dyn Fn() -> Result<()>>>,
    starts: Cell<u8>,
    sweeps: RefCell<Vec<Sweep>>,
}

impl SessionManager for ProbeManager {
    fn invocation(&self) -> Option<Id> {
        Some(self.assignment.enrollment.invocation)
    }

    fn probe_pins(&self) -> Option<(&ProbePins, QuotaLimits)> {
        Some((&self.pins, self.assignment.limits))
    }

    fn start(
        &self,
        target: Target,
        activation: Option<Activation>,
        _: Instant,
    ) -> Result<WriterLink> {
        ensure!(self.worker.borrow().is_none(), UNCONFIRMED);
        if target.allocation.is_none()
            && let Some(check) = &self.before_unassigned_start
        {
            check()?;
        }
        self.starts.set(self.starts.get() + 1);
        let (link, writer) = fixture::pair_for(
            target.scope,
            activation.unwrap_or(Activation {
                epoch: 1,
                lease: [1; 16],
                generation: 1,
                previous_boot: None,
                cleanup: None,
            }),
            self.assignment.enrollment.invocation,
            [self.starts.get() + 80; 16],
        );
        assert!(self.pending.replace(Some(writer)).is_none());
        Ok(link)
    }

    fn start_qualification(
        &self,
        target: Target,
        activation: Option<Activation>,
        start: StartAttempt,
        sweep: Sweep,
        by: Instant,
    ) -> Result<Option<(WriterLink, Option<FenceProof>)>> {
        self.sweeps.borrow_mut().push(sweep);
        let link = self.start(target, activation, by)?;
        let proof = sweep.predecessor.map(|predecessor| FenceProof {
            predecessor,
            challenge: start.challenge,
            supervisor: start.supervisor,
            helper: link.invocation(),
        });
        Ok(Some((link, proof)))
    }

    fn prepare(
        &self,
        _: &WriterLink,
        target: Target,
        active: Activation,
        _: Instant,
    ) -> Result<Option<GrantCandidate>> {
        let mut assignment = self.assignment;
        assignment.allocation = target.allocation;
        let mut grant = candidate(assignment, 92, active.generation);
        grant.pin.lease = active.lease;
        grant.facts.live_inodes = target.scope.baseline_objects;
        grant.facts.peak.charged_bytes = 8192;
        Ok(Some(grant))
    }

    fn bind(&self, link: &WriterLink, active: Activation, by: Instant) -> Result<()> {
        let writer = self.pending.take().unwrap().with_activation(active);
        let media = self.media.clone();
        let before_confirmation = self.before_confirmation.clone();
        self.worker.replace(Some(thread::spawn(move || {
            let mut disconnected = false;
            let result = writer.serve_interruptible(by, |work, _, _| {
                let mut media = media.lock().unwrap();
                let object = [55; 16];
                if matches!(&media.disconnect, Some(Disconnect::Before(effect)) if *effect == work.effect) {
                    media.effects.push(work.effect);
                    media.disconnect = None;
                    disconnected = true;
                    return Ok(None);
                }
                let mut lose_reply = matches!(&media.disconnect, Some(Disconnect::After(effect)) if *effect == work.effect);
                let reply = match work.effect {
                    Effect::InspectProbe {
                        check: ProbeCheck::Admission { .. },
                    } => Reply::Complete,
                    Effect::InspectProbe { .. } | Effect::InspectFlat => Reply::Flat {
                        object: media.named.then_some(object),
                        live_objects: u64::from(media.staged || media.named),
                        charged_bytes: media.bytes + media.residual_bytes,
                        named_bytes: if media.named { media.bytes } else { 0 },
                    },
                    Effect::StageFlat => {
                        assert!(!media.staged && !media.named);
                        media.staged = true;
                        Reply::Staged { object }
                    }
                    Effect::PublishFlat { object: requested } => {
                        assert!(media.staged && !media.named && requested == object);
                        media.staged = false;
                        media.named = true;
                        Reply::Complete
                    }
                    Effect::WriteFlat { length, .. } => {
                        assert!(media.named);
                        if matches!(media.disconnect, Some(Disconnect::PartialWrite)) {
                            media.bytes = length / 2;
                            lose_reply = true;
                        } else {
                            media.bytes = length;
                        }
                        Reply::Complete
                    }
                    Effect::RemoveFlat { object: requested } => {
                        assert!(media.named && requested == object && work.owner.is_some());
                        media.named = false;
                        media.bytes = 0;
                        media.unlinks += 1;
                        if matches!(media.disconnect, Some(Disconnect::AfterUnlink)) {
                            lose_reply = true;
                        } else {
                            assert_eq!(media.residual_bytes, 0);
                            media.syncs += 1;
                        }
                        Reply::Complete
                    }
                    Effect::SyncFlatAbsence => {
                        assert!(
                            !media.named
                                && !media.staged
                                && media.bytes == 0
                                && work.owner.is_some()
                        );
                        assert_eq!(media.residual_bytes, 0);
                        media.syncs += 1;
                        if let Some(advance) = &before_confirmation {
                            advance()?;
                        }
                        Reply::Complete
                    }
                    _ => panic!("unexpected qualification effect"),
                };
                media.effects.push(work.effect);
                if lose_reply {
                    media.disconnect = None;
                    disconnected = true;
                    return Ok(None);
                }
                Ok(Some(reply))
            });
            if disconnected {
                assert!(result.is_err());
                Ok(())
            } else {
                result
            }
        })));
        fixture::connect(link, active, by)
    }

    fn drain(&self, link: WriterLink, _: Instant) -> Result<()> {
        drop(link);
        self.pending.take();
        if let Some(thread) = self.worker.take() {
            thread.join().unwrap()?;
        }
        Ok(())
    }
}

fn probe_manager(fixture: &Fixture) -> ProbeManager {
    let mut assignment = assignment();
    let scope = assignment.scope;
    assignment.enrollment.binding = fixture.enrollment.binding();
    assignment.enrollment.journal = fixture.enrollment.journal_binding();
    assignment.enrollment.boot = fixture.enrollment.boot;
    assignment.allocation = None;
    assignment.limits = QuotaLimits {
        bytes: 65_536,
        objects: 16,
    };
    ProbeManager {
        assignment,
        pins: ProbePins {
            scope: (
                scope.id,
                scope.gid,
                scope.anchor,
                scope.baseline_objects,
                scope.baseline_bytes,
            ),
            claim_bytes: 8192,
            charge_bytes: 4096,
            over_budget_bytes: 65_536,
        },
        pending: RefCell::default(),
        worker: RefCell::default(),
        media: Arc::default(),
        before_confirmation: None,
        before_unassigned_start: None,
        starts: Cell::default(),
        sweeps: RefCell::default(),
    }
}

const PREPARATION: Id = [62; 16];

fn live_probe(
    fixture: &Fixture,
    manager: &ProbeManager,
    store: &VmStore,
    installed: &InstalledScope,
    golden: CatalogBinding,
) -> Result<Session> {
    let assignment = manager.assignment;
    let clock = PairedClock::open(Box::new(KernelClock))?;
    GuestLedger::open_private(store).map_err(|refusal| anyhow::anyhow!("{refusal:?}"))?;
    let published = PublishedWriter::default();
    let mut custody = Custody {
        probe: assignment.scope,
        owner: assignment.enrollment.owner,
        store,
        enrollment: &fixture.enrollment,
        manager,
        slot: SessionSlot::default(),
        published: &published,
        installed: Some((installed, &clock)),
    };
    let by = Instant::now() + std::time::Duration::from_secs(5);
    let mut session = custody.bootstrap(None, by)?;
    let root = private_temp();
    let gate = Arc::new(ReleaseGate::open(root.path())?);
    let selection = Arc::new(InstalledLinuxSelection::default());
    let now = clock.sample()?.release();
    let p = Preparation {
        nonce: [61; 32],
        transaction_id: PREPARATION,
        deployment_id: [63; 16],
        release_digest: [64; 32],
        candidate_digest: [65; 32],
        invocation_id: assignment.enrollment.invocation,
        boot_id: assignment.enrollment.boot,
        deadline_utc_ms: i64::try_from(now.utc_ms + 20_000)?,
        deadline_monotonic_ms: i64::try_from(now.monotonic_ms + 20_000)?,
    };
    let intake = selection.read().authenticate(None, "")?;
    let run = gate.reserve_preparation(&selection, p, [66; 32], intake.incarnation(), now)?;
    let _lifetime = run.lifetime();
    let result = custody.qualify_probe(
        &mut session,
        QualificationRequest {
            run,
            golden,
            recipe: [0x33; 32],
            resources: Resources {
                vcpus: 2,
                guest_ram: 2 << 30,
                overhead_ram: 1 << 30,
            },
            host: HostObservation {
                owner_idle: Some(true),
                logical_cpus: Some(16),
                available_ram: Some(64 << 30),
                capacity: Some(Capacity {
                    free_bytes: 100 << 30,
                    managed_bytes: 64 << 30,
                }),
            },
        },
        by,
    );
    custody.slot.retire(|link| manager.drain(link, by))?;
    result?;
    Ok(session)
}

#[test]
fn live_qualification_creates_one_private_claim_then_reacquires_and_settles_it() -> Result<()> {
    let setup = Setup::open()?;
    let fixture = Fixture::new();
    let store = setup.ctrl.share_native_store();
    let manager = probe_manager(&fixture);
    let charge = store.read_only(|db| crate::store::vm::disk_bytes(db))?;
    let golden = CatalogBinding::read_back(&setup.ctrl, &setup.scope, "ubuntu-test")?;
    let session = live_probe(&fixture, &manager, &store, &setup.scope, golden)?;
    let media = manager.media.lock().unwrap();
    assert!(!media.staged && !media.named && media.bytes == 0);
    assert!(
        media
            .effects
            .iter()
            .map(Effect::opcode)
            .eq([4, 4, 1, 4, 2, 3, 4, 4, 5])
    );
    assert_eq!(session.binding.epoch.number, 3);
    store.read_only(|db| {
        let record = ledger::reservation(db, PREPARATION)?.unwrap();
        assert_eq!(record.phase, Phase::Disposed);
        assert_eq!(record.charge, 8192);
        assert_eq!(crate::store::vm::disk_bytes(db)?, charge);
        assert_eq!(
            crate::store::vm::count(
                db,
                "SELECT count(*) FROM linux_test_disposal_v1 WHERE operation=?1",
                [record.operation]
            )?,
            1
        );
        assert_eq!(
            crate::store::vm::count(db, "SELECT count(*) FROM linux_test_qualification_v1", [])?,
            1
        );
        Ok(())
    })
}

#[test]
fn reopened_private_flat_claims_use_only_the_recovery_verb_before_normal_bootstrap() -> Result<()> {
    use super::super::qualification::{assigned, commit_intent, designate};
    use crate::{
        store::vm::linux_test::{
            pin_flat_disposal,
            qualification::{PreparationPin, Reserve, StartOutcome},
        },
        vm::linux_storage::clone::writer::{CloneLayout, record_plan},
    };

    let object = [55_u8; 16];
    let sync = || Some(Effect::SyncFlatAbsence);
    let remove = || Some(Effect::RemoveFlat { object });
    for (state, named, intent, stale, terminal) in [
        ("pending", false, false, false, sync()),
        ("identified", false, false, false, sync()),
        ("linking", false, false, false, sync()),
        ("linking", false, true, false, sync()),
        ("linking", true, true, false, remove()),
        ("active", true, false, false, remove()),
        ("active", true, true, false, remove()),
        ("active", false, true, false, sync()),
        ("active", false, false, false, None),
        ("active", false, true, true, sync()),
    ] {
        let allowed = terminal.is_some() && !stale;
        let dir = private_temp();
        let fixture = Fixture::new();
        let stock = Setup::open()?;
        let now = 1_000;
        let pristine = VmStore::open(dir.path(), now)?;
        let mut a = assignment();
        a.enrollment.binding = fixture.enrollment.binding();
        a.enrollment.journal = fixture.enrollment.journal_binding();
        a.enrollment.boot = fixture.enrollment.boot;
        a.allocation = None;
        let scope = a.scope;
        let preparation = PreparationPin {
            id: [71; 16],
            nonce: [72; 32],
            stage: [73; 32],
            deployment: [74; 16],
            release: [75; 32],
            candidate: [76; 32],
            invocation: a.enrollment.invocation,
            boot: a.enrollment.boot,
            selection: 1,
            deadline_utc_ms: 5_000,
            deadline_monotonic_ms: 5_000,
        };
        let record = pristine.transact(|db| {
            let tpl = stock.scope.template_id;
            db.execute(
                "INSERT INTO vm_templates(id,guest,recipe_digest,disk_digest,vars_digest,bytes)
                 VALUES(?1,1,?2,?3,?4,4096)",
                params![tpl, [78_u8; 32], [79_u8; 32], [80_u8; 32]],
            )?;
            let mut record = ledger::reserve(
                db,
                &Reserve {
                    pin: &preparation,
                    journal: a.enrollment.journal,
                    scope: ledger::QualificationScope {
                        id: scope.id,
                        gid: scope.gid,
                        anchor: scope.anchor,
                        objects: scope.baseline_objects,
                        bytes: scope.baseline_bytes,
                    },
                    charge: 8192,
                    template: tpl,
                    recipe: [78; 32],
                    principal: &stock.scope.principal,
                    now,
                },
            )?;
            let attempt = StartAttempt {
                preparation: record.id,
                boot: a.enrollment.boot,
                scope: scope.id,
                supervisor: a.enrollment.invocation,
                challenge: [81; 16],
            };
            ledger::begin_start(db, attempt)?;
            let helper = [82; 16];
            ledger::resolve_start(db, attempt, StartOutcome::Started(helper))?;
            let epoch = WriterEpoch::advance_gated_in(db, &fixture.enrollment, false, |_| Ok(()))?;
            let claim = assigned(record).allocation.unwrap();
            let mut bound = a;
            bound.allocation = Some(claim);
            let candidate = candidate(bound, 83, 1);
            SupervisorJournal(&pristine).grant(StorageTx::within(db), &bound, candidate)?;
            ledger::commit_writer_pin(
                db,
                record,
                WriterPin {
                    helper,
                    boot: a.enrollment.boot,
                    binding: epoch.binding,
                    epoch: epoch.number,
                    lease: candidate.pin.lease,
                    generation: candidate.pin.generation,
                },
            )?;
            ledger::materialize(db, record)?;
            record_plan(
                db,
                record.journal,
                epoch,
                claim,
                scope,
                record.charge,
                CloneLayout::Flat,
            )?;
            record.phase = Phase::Materialized;
            if state != "pending" {
                db.execute(
                    "UPDATE linux_test_allocation_v1 SET state=?1,identity=?2",
                    params![state, object],
                )?;
            }
            if intent {
                let owner = designate(db, record, now, false)?;
                pin_flat_disposal(db, claim.operation, scope.id, owner)?;
                commit_intent(db, record, object, owner)?;
            }
            Ok(record)
        })?;
        drop(pristine);
        let store = Arc::new(VmStore::open(dir.path(), now + 1)?);
        GuestLedger::open_private(&store).map_err(|refusal| anyhow::anyhow!("{refusal:?}"))?;
        let clock = PairedClock::open(Box::new(KernelClock))?;
        let manager = ProbeManager {
            assignment: a, pins: ProbePins { scope: (scope.id, scope.gid, scope.anchor, scope.baseline_objects, scope.baseline_bytes),
                claim_bytes: 8192, charge_bytes: 4096, over_budget_bytes: 65_536 },
            pending: RefCell::default(), worker: RefCell::default(),
            media: Arc::new(Mutex::new(Media { named, bytes: if named {4096} else {0}, ..Media::default() })),
            before_confirmation: stale.then(|| {
                let store = store.clone();
                let change: Arc<dyn Fn() -> Result<()> + Send + Sync> = Arc::new(move || store.transact(|db| {
                    assert_eq!(db.execute("UPDATE linux_test_qualification_start_v1 SET challenge=?2 WHERE preparation=?1",
                        params![record.id,[84_u8;16]])?, 1);
                    Ok(())
                }));
                change
            }),
            before_unassigned_start: Some(Box::new({
                let store = store.clone();
                move || {
                    assert!(allowed, "normal startup before eligible cleanup");
                    store.read_only(|db| {
                        assert_eq!(ledger::reservation(db, record.id)?.unwrap().phase, Phase::Disposed);
                        assert_eq!(crate::store::vm::disk_bytes(db)?, Some(4096));
                        assert_eq!(crate::store::vm::count(
                            db,
                            "SELECT count(*) FROM linux_test_disposal_v1 WHERE operation=?1",
                            [record.operation],
                        )?, 1);
                        Ok(())
                    })
                }
            })),
            starts: Cell::default(),
            sweeps: RefCell::default(),
        };
        let published = PublishedWriter::default();
        let mut service = Custody {
            probe: scope,
            owner: a.enrollment.owner,
            store: &store,
            enrollment: &fixture.enrollment,
            manager: &manager,
            slot: SessionSlot::default(),
            published: &published,
            installed: Some((&stock.scope, &clock)),
        };
        let by = Instant::now() + std::time::Duration::from_secs(5);
        let opened = service.bootstrap(None, by);
        assert_eq!(
            opened.is_ok(),
            allowed,
            "{state}, named={named}, intent={intent}: {:?}",
            opened.err()
        );
        let effects = std::mem::take(&mut manager.media.lock().unwrap().effects);
        let expected: Vec<_> = std::iter::once(Effect::InspectFlat)
            .chain(terminal)
            .collect();
        assert_eq!(effects, expected);
        if allowed {
            assert!(published.get().is_ok());
            service.slot.retire(|link| manager.drain(link, by))?;
        } else {
            assert!(published.get().is_err());
        }
        store.read_only(|db| {
            assert_eq!(
                ledger::reservation(db, record.id)?.unwrap().phase,
                if allowed {
                    Phase::Disposed
                } else {
                    Phase::Materialized
                }
            );
            assert_eq!(
                crate::store::vm::disk_bytes(db)?,
                Some(if allowed { 4096 } else { 12288 })
            );
            Ok(())
        })?;
    }
    Ok(())
}
