use super::super::super::{
    ProbePins, QUALIFY_PROBE_TIMEOUT, QualificationRequest, STARTUP_TIMEOUT,
    journal::tests::candidate,
};
use super::*;
use crate::{
    service::{
        application::tests::private_temp,
        linux_test_installed::{
            InstalledLinuxSelection, Preparation, clock::KernelClock, release::ReleaseGate,
        },
    },
    store::vm::linux_test::{
        BootEpoch, BootRequest, ReleaseOwner, ReleaseRoute,
        qualification::{self as ledger, Phase},
    },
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

mod admission;
mod lock_order;
mod normal_entry;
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
    /// The staging cleanup activity that owns removal. The medium outlives
    /// each helper bind, so one owner is held across reconnects and reopens.
    owner: Option<ReleaseOwner>,
}

impl Media {
    /// Record the staging owner on first sight and refuse any later change to
    /// any of its fields.
    fn record_owner(&mut self, owner: ReleaseOwner) -> Result<(), &'static str> {
        if owner.activity <= 0 || owner.route != ReleaseRoute::Staging || owner.boot.is_some() {
            return Err("cleanup owner is not a staging activity");
        }
        if *self.owner.get_or_insert(owner) != owner {
            return Err("cleanup owner differs from the recorded staging activity");
        }
        Ok(())
    }

    /// Check the complete owner on one request, as production builds it. Live
    /// staging and probe effects carry none. Every recovery or cleanup effect
    /// carries the helper's cleanup authority owner, when it has one, and the
    /// recorded staging owner.
    fn check_owner(
        &mut self,
        effect: &Effect,
        owner: Option<ReleaseOwner>,
        authority: Option<ReleaseOwner>,
    ) -> Result<(), &'static str> {
        let cleanup = matches!(
            effect,
            Effect::InspectFlat | Effect::RemoveFlat { .. } | Effect::SyncFlatAbsence
        );
        match (cleanup, owner) {
            (false, None) => Ok(()),
            (false, Some(_)) => Err("staging request carried a cleanup owner"),
            (true, None) => Err("cleanup request without an owner"),
            (true, Some(owner)) => {
                if authority.is_some_and(|authority| authority != owner) {
                    return Err("cleanup owner differs from the helper authority");
                }
                self.record_owner(owner)
            }
        }
    }
}

/// Where the second tracked launch of one run, the turnover, loses its bind.
enum BindFault {
    /// After the epoch commit and before delivery, with the new helper alive or gone.
    Undelivered {
        alive: bool,
    },
    ReplyLost,
}

type OnEffect = Arc<dyn Fn(&Effect) + Send + Sync>;
type AfterSweep = Box<dyn Fn(&mut Option<FenceProof>) -> Result<()>>;

#[derive(Default)]
struct Hooks {
    /// Set to require that no manager call and no helper effect runs inside one
    /// of this store's transactions.
    outside: Option<Arc<VmStore>>,
    on_admission: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Sees every helper effect before it runs.
    on_effect: Option<OnEffect>,
    /// Runs between a completed sweep and its reply, and may change the proof.
    after_sweep: Option<AfterSweep>,
    /// The next tracked launch is answered `NotSubmitted`, as the root side answers one
    /// whose resource reconciliation is incomplete.
    unswept: Cell<bool>,
    turnover: Cell<Option<BindFault>>,
    /// The responder of this tracked launch dies after submission, unanswered.
    unanswered: Cell<Option<usize>>,
    /// A started helper that no custody session drained.
    survivor: RefCell<Option<(Id, fixture::Writer)>>,
}

struct ProbeManager {
    assignment: Assignment,
    pins: ProbePins,
    pending: RefCell<Option<fixture::Writer>>,
    worker: RefCell<Option<thread::JoinHandle<Result<()>>>>,
    media: Arc<Mutex<Media>>,
    before_confirmation: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
    before_unassigned_start: Option<Box<dyn Fn() -> Result<()>>>,
    hooks: Hooks,
    starts: Cell<u8>,
    sweeps: RefCell<Vec<Sweep>>,
}

fn require_outside(store: Option<&Arc<VmStore>>, step: &str) {
    if let Some(store) = store {
        assert!(
            store.try_live_connection().is_ok(),
            "{step} runs inside a store transaction"
        );
    }
}

impl ProbeManager {
    fn leave_running(&self, helper: Id) {
        let writer = self.pending.take().unwrap();
        assert!(
            self.hooks
                .survivor
                .replace(Some((helper, writer)))
                .is_none()
        );
    }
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
        require_outside(self.hooks.outside.as_ref(), "helper launch");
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
        if self.hooks.unswept.take() {
            return Ok(None);
        }
        // A sweep ends the helpers its evidence names, and no other one.
        let named = [
            sweep.last_started,
            sweep.predecessor.map(|writer| writer.helper),
        ];
        self.hooks
            .survivor
            .borrow_mut()
            .take_if(|(helper, _)| named.contains(&Some(*helper)));
        let link = self.start(target, activation, by)?;
        if self.hooks.unanswered.get() == Some(self.sweeps.borrow().len()) {
            self.hooks.unanswered.take();
            self.leave_running(link.invocation());
            return Err(UNCONFIRMED.into());
        }
        let mut proof = sweep.predecessor.map(|predecessor| FenceProof {
            predecessor,
            challenge: start.challenge,
            supervisor: start.supervisor,
            helper: link.invocation(),
        });
        if let Some(change) = &self.hooks.after_sweep {
            change(&mut proof)?;
        }
        Ok(Some((link, proof)))
    }

    fn prepare(
        &self,
        _: &WriterLink,
        target: Target,
        active: Activation,
        _: Instant,
    ) -> Result<Option<GrantCandidate>> {
        require_outside(self.hooks.outside.as_ref(), "grant observation");
        let mut assignment = self.assignment;
        assignment.allocation = target.allocation;
        let mut grant = candidate(assignment, 92, active.generation);
        grant.pin.lease = active.lease;
        grant.facts.live_inodes = target.scope.baseline_objects;
        grant.facts.peak.charged_bytes = 8192;
        Ok(Some(grant))
    }

    fn bind(&self, link: &WriterLink, active: Activation, by: Instant) -> Result<()> {
        require_outside(self.hooks.outside.as_ref(), "helper activation");
        let turnover = self.sweeps.borrow().len() == 2;
        let fault = turnover.then(|| self.hooks.turnover.take()).flatten();
        if let Some(BindFault::Undelivered { alive }) = fault {
            if alive {
                self.leave_running(link.invocation());
            } else {
                self.pending.take();
            }
            return Err(UNCONFIRMED.into());
        }
        let writer = self.pending.take().unwrap().with_activation(active);
        let authority = active.cleanup.map(|cleanup| cleanup.owner);
        if let Some(owner) = authority {
            assert_eq!(self.media.lock().unwrap().record_owner(owner), Ok(()));
        }
        let media = self.media.clone();
        let before_confirmation = self.before_confirmation.clone();
        let (outside, on_admission) = (self.hooks.outside.clone(), self.hooks.on_admission.clone());
        let on_effect = self.hooks.on_effect.clone();
        self.worker.replace(Some(thread::spawn(move || {
            let mut disconnected = false;
            let result = writer.serve_interruptible(by, |work, _, _| {
                require_outside(outside.as_ref(), "helper effect");
                if let Some(seen) = &on_effect {
                    seen(&work.effect);
                }
                let mut media = media.lock().unwrap();
                assert_eq!(
                    media.check_owner(&work.effect, work.owner, authority),
                    Ok(()),
                    "{:?} owned by {:?}",
                    work.effect,
                    work.owner
                );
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
                    } => {
                        if let Some(admission) = &on_admission {
                            admission();
                        }
                        Reply::Complete
                    }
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
                        assert!(media.named && requested == object);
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
                        assert!(!media.named && !media.staged && media.bytes == 0);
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
        fixture::connect(link, active, by)?;
        ensure!(fault.is_none(), UNCONFIRMED);
        Ok(())
    }

    fn drain(&self, link: WriterLink, _: Instant) -> Result<()> {
        require_outside(self.hooks.outside.as_ref(), "helper drain");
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
        hooks: Hooks::default(),
        starts: Cell::default(),
        sweeps: RefCell::default(),
    }
}

const PREPARATION: Id = [62; 16];

fn probe_request(id: Id) -> Preparation {
    Preparation {
        nonce: [id[0] - 1; 32],
        transaction_id: id,
        deployment_id: [63; 16],
        release_digest: [64; 32],
        candidate_digest: [65; 32],
        invocation_id: [0; 16],
        boot_id: [0; 16],
        deadline_utc_ms: 0,
        deadline_monotonic_ms: 0,
    }
}

/// The complete owner every cleanup request must carry: the pinned staging
/// cleanup activity recorded on this qualification's VM.
fn staging_owner(db: &rusqlite::Connection, record: ledger::Reservation) -> Result<ReleaseOwner> {
    let activity: Option<i64> = db.query_row(
        "SELECT cleanup_activity FROM linux_test_qualification_v1 WHERE preparation=?1",
        [record.id],
        |row| row.get(0),
    )?;
    let activity = activity.ok_or_else(|| anyhow::anyhow!("no staging cleanup activity"))?;
    assert_eq!(
        crate::store::vm::count(
            db,
            "SELECT count(*) FROM activity WHERE id=?1 AND vm=?2 AND action=10",
            params![activity, record.vm]
        )?,
        1
    );
    Ok(ReleaseOwner {
        activity,
        route: ReleaseRoute::Staging,
        boot: None,
    })
}

fn live_probe(
    fixture: &Fixture,
    manager: &ProbeManager,
    store: &VmStore,
    installed: &InstalledScope,
    golden: CatalogBinding,
) -> Result<Session> {
    let request = probe_request(PREPARATION);
    live_probe_with(
        fixture,
        manager,
        store,
        installed,
        (golden, request),
        |_, _, _| {},
    )
}

/// `reserved` sees the release gate and selection the live reservation uses, and may change
/// the request before the custody takes it.
fn live_probe_with(
    fixture: &Fixture,
    manager: &ProbeManager,
    store: &VmStore,
    installed: &InstalledScope,
    (golden, request): (CatalogBinding, Preparation),
    reserved: impl FnOnce(&Arc<ReleaseGate>, &Arc<InstalledLinuxSelection>, &mut QualificationRequest),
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
    // The production budgets exceed one 5 s wire lease. Every frame must clamp to it.
    let mut session = custody.bootstrap(None, Instant::now() + STARTUP_TIMEOUT)?;
    let by = Instant::now() + QUALIFY_PROBE_TIMEOUT;
    let root = private_temp();
    let gate = Arc::new(ReleaseGate::open(root.path())?);
    let selection = Arc::new(InstalledLinuxSelection::default());
    let now = clock.sample()?.release();
    let p = Preparation {
        invocation_id: assignment.enrollment.invocation,
        boot_id: assignment.enrollment.boot,
        deadline_utc_ms: i64::try_from(now.utc_ms + 20_000)?,
        deadline_monotonic_ms: i64::try_from(now.monotonic_ms + 20_000)?,
        ..request
    };
    let intake = selection.read().authenticate(None, "")?;
    let run = gate.reserve_preparation(&selection, p, [66; 32], intake.incarnation(), now)?;
    let _lifetime = run.lifetime();
    let mut request = QualificationRequest {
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
    };
    reserved(&gate, &selection, &mut request);
    let result = custody.qualify_probe(&mut session, request, by);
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
        assert_eq!(media.owner, Some(staging_owner(db, record)?));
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
        let (record, staged) = pristine.transact(|db| {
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
            let mut staged = None;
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
                staged = Some(owner);
            }
            Ok((record, staged))
        })?;
        drop(pristine);
        let store = Arc::new(VmStore::open(dir.path(), now + 1)?);
        GuestLedger::open_private(&store).map_err(|refusal| anyhow::anyhow!("{refusal:?}"))?;
        let clock = PairedClock::open(Box::new(KernelClock))?;
        let manager = ProbeManager {
            assignment: a, pins: ProbePins { scope: (scope.id, scope.gid, scope.anchor, scope.baseline_objects, scope.baseline_bytes),
                claim_bytes: 8192, charge_bytes: 4096, over_budget_bytes: 65_536 },
            pending: RefCell::default(), worker: RefCell::default(),
            media: Arc::new(Mutex::new(Media { named, bytes: if named {4096} else {0}, owner: staged, ..Media::default() })),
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
            hooks: Hooks::default(),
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
        // Longer than one wire lease, like production, so recovery frames and the
        // cleanup authority must clamp to it.
        let by = Instant::now() + STARTUP_TIMEOUT;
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
        // Recovery reused the owner designated before reopen, if any, and every
        // request carried the staging activity now recorded in the ledger.
        let seen = manager.media.lock().unwrap().owner;
        assert_eq!(
            seen,
            Some(store.read_only(|db| staging_owner(db, record))?),
            "{state}, named={named}, intent={intent}"
        );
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

#[test]
fn cleanup_owner_check_refuses_every_missing_or_changed_owner_field() {
    let object = [55; 16];
    let remove = || Effect::RemoveFlat { object };
    let staged = ReleaseOwner {
        activity: 7,
        route: ReleaseRoute::Staging,
        boot: None,
    };
    let boot = BootEpoch {
        epoch: 1,
        request: BootRequest {
            operation: [1; 16],
            activity: 7,
            boot: [2; 16],
            worker: [3; 16],
            transport: [4; 16],
        },
    };
    // Live staging and probe effects never carry a cleanup owner.
    for effect in [
        Effect::StageFlat,
        Effect::PublishFlat { object },
        Effect::WriteFlat {
            object,
            length: 4096,
            sha256: [1; 32],
        },
        Effect::InspectProbe {
            check: ProbeCheck::Observation,
        },
    ] {
        let mut media = Media::default();
        assert_eq!(media.check_owner(&effect, None, None), Ok(()));
        assert!(media.check_owner(&effect, Some(staged), None).is_err());
        assert_eq!(media.owner, None);
    }
    // Each cleanup effect needs an owner, and the first one is recorded.
    for effect in [Effect::InspectFlat, remove(), Effect::SyncFlatAbsence] {
        let mut media = Media::default();
        assert!(media.check_owner(&effect, None, None).is_err());
        assert!(media.check_owner(&effect, None, Some(staged)).is_err());
        assert_eq!(media.check_owner(&effect, Some(staged), None), Ok(()));
        assert_eq!(media.owner, Some(staged));
    }
    for invalid in [
        ReleaseOwner {
            activity: 0,
            ..staged
        },
        ReleaseOwner {
            boot: Some(boot),
            ..staged
        },
        ReleaseOwner {
            route: ReleaseRoute::Recovery,
            ..staged
        },
    ] {
        assert!(Media::default().record_owner(invalid).is_err());
    }
    for changed in [
        ReleaseOwner {
            activity: 8,
            ..staged
        },
        ReleaseOwner {
            route: ReleaseRoute::Stop,
            ..staged
        },
        ReleaseOwner {
            route: ReleaseRoute::Recovery,
            ..staged
        },
        ReleaseOwner {
            route: ReleaseRoute::Expiry,
            ..staged
        },
        ReleaseOwner {
            boot: Some(boot),
            ..staged
        },
    ] {
        // A later request, or a later helper's authority, against the
        // recorded staging activity.
        let mut media = Media::default();
        assert_eq!(media.check_owner(&remove(), Some(staged), None), Ok(()));
        assert!(
            media
                .check_owner(&Effect::SyncFlatAbsence, Some(changed), None)
                .is_err()
        );
        assert!(
            media
                .check_owner(&Effect::InspectFlat, Some(changed), Some(changed))
                .is_err()
        );
        assert!(media.record_owner(changed).is_err());
        assert_eq!(media.owner, Some(staged));
        // A request against its own helper's cleanup authority, before any
        // owner is recorded.
        for (owner, authority) in [(changed, staged), (staged, changed)] {
            let mut fresh = Media::default();
            assert!(
                fresh
                    .check_owner(&Effect::SyncFlatAbsence, Some(owner), Some(authority))
                    .is_err()
            );
            assert_eq!(fresh.owner, None);
        }
    }
    // The unchanged owner passes across a reconnect seeded by the authority.
    let mut media = Media::default();
    assert_eq!(media.record_owner(staged), Ok(()));
    for effect in [Effect::InspectFlat, remove(), Effect::SyncFlatAbsence] {
        assert_eq!(
            media.check_owner(&effect, Some(staged), Some(staged)),
            Ok(())
        );
    }
}
