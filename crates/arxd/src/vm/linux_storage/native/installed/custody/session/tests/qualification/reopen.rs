//! Interrupt live V24 qualification and its same-boot recovery. Only the manager
//! proof and physical media are synthetic. Each bootstrap opens a new store.
use super::super::super::qualification::assigned;
use super::*;
use crate::{
    store::vm::{
        count, disk_bytes,
        installed_linux::EnrollmentInput,
        linux_test::{DROP_V24, DROP_V25, DROP_V26},
    },
    vm::{Clock, ClockReading, VmController, VmPolicy, linux_storage::clone::writer::receipt},
};
use ledger::{Reservation, StartOutcome};
use sha2::{Digest, Sha256};

mod stale_authority;
mod turnover;

const OBJECT: Id = [55; 16];
const REMOVE: Effect = Effect::RemoveFlat { object: OBJECT };
const PUBLISH: Effect = Effect::PublishFlat { object: OBJECT };
const SYNC: Effect = Effect::SyncFlatAbsence;
const INSPECT: Effect = Effect::InspectFlat;
const BASELINE: Effect = Effect::InspectProbe {
    check: ProbeCheck::Baseline {
        bytes: 8192,
        oversized: 65_536,
    },
};

fn live_effects() -> [Effect; 9] {
    let observe = || Effect::InspectProbe {
        check: ProbeCheck::Observation,
    };
    [
        Effect::InspectProbe {
            check: ProbeCheck::Admission {
                bytes: 8192,
                objects: 1,
            },
        },
        BASELINE,
        Effect::StageFlat,
        observe(),
        PUBLISH,
        Effect::WriteFlat {
            object: OBJECT,
            length: 4096,
            sha256: Sha256::digest([0xa5_u8; 4096]).into(),
        },
        observe(),
        observe(),
        REMOVE,
    ]
}

struct OpenClock(ClockReading);
impl Clock for OpenClock {
    fn now(&self) -> ClockReading {
        self.0
    }
}

enum Cut {
    Sql(&'static str),
    Wire(Disconnect),
    Bind(BindFault),
    /// The responder of the numbered tracked launch dies after submission.
    Unanswered(usize),
    /// The root side refuses the launch before it starts a helper.
    Unswept,
    MissingCustody,
    NoFault,
}

impl Cut {
    fn arm(&self, store: &VmStore) -> Result<()> {
        if let Self::Sql(edge) = self {
            // Connection-local so closing the store also removes the fault.
            store.transact(|db| {
                db.execute_batch(&format!(
                    "CREATE TEMP TRIGGER interrupt {edge}
                     BEGIN SELECT RAISE(ABORT,'interrupted qualification'); END;"
                ))?;
                Ok(())
            })?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Reserved,
    Held(&'static str, bool),
    Receipt,
    Disposed,
    Cancelled,
}

struct Case {
    dir: tempfile::TempDir,
    fixture: Fixture,
    manager: ProbeManager,
    installed: InstalledScope,
    record: Reservation,
    state: State,
    cleanup: Option<i64>,
    writer: Option<WriterPin>,
}

impl Case {
    fn start(migrate: bool, cut: Cut, sent: usize, state: State) -> Result<Self> {
        let dir = private_temp();
        let clock = PairedClock::open(Box::new(KernelClock))?;
        let open = || {
            VmController::open(
                dir.path(),
                VmPolicy::default(),
                OpenClock(clock.sample()?.vm()),
            )
        };
        let ctrl = open()?;
        ctrl.installed_seed_template([0x10; 16], [0x20; 16], "ubuntu-test", [0x33; 32])?;
        let installed = ctrl.installed_ensure_enrollment(&EnrollmentInput {
            principal: "alice",
            uid: 1000,
            gid: 1000,
            credential_incarnation: 1,
            template_id: [0x10; 16],
            golden_generation: [0x20; 16],
            binding_digest: [0x44; 32],
        })?;
        let ctrl = if migrate {
            ctrl.share_native_store().transact(|db| {
                db.execute_batch(DROP_V26)?;
                db.execute_batch(DROP_V25)?;
                db.execute_batch(DROP_V24)?;
                db.pragma_update(None, "user_version", 23)?;
                Ok(())
            })?;
            drop(ctrl);
            open()?
        } else {
            ctrl
        };
        let store = ctrl.share_native_store();
        store.transact(|db| {
            assert_eq!(count(db, "PRAGMA user_version", [])?, i64::from(VmStore::SCHEMA_VERSION));
            assert_eq!(disk_bytes(db)?, Some(4096));
            // Count committed discharges even across process boundaries. The
            // audit insert rolls back with any interrupted settlement.
            db.execute_batch(
                "CREATE TABLE discharges(vm BLOB, activity INTEGER, bytes INTEGER);
                 CREATE TRIGGER count_discharge AFTER DELETE ON vm_disk_claims
                 BEGIN INSERT INTO discharges VALUES(OLD.vm,OLD.activity_id,OLD.persistent+OLD.staging); END;"
            )?;
            Ok(())
        })?;
        let fixture = Fixture::new();
        let manager = probe_manager(&fixture);
        let golden = CatalogBinding::read_back(&ctrl, &installed, "ubuntu-test")?;
        cut.arm(&store)?;
        let complete = matches!(cut, Cut::NoFault);
        let launches = match cut {
            Cut::Unanswered(launch) => launch,
            _ if sent == 1 => 0,
            _ if sent < 7 => 1,
            _ => 2,
        };
        match cut {
            Cut::Wire(fault) => manager.media.lock().unwrap().disconnect = Some(fault),
            Cut::Bind(fault) => manager.hooks.turnover.set(Some(fault)),
            Cut::Unanswered(launch) => manager.hooks.unanswered.set(Some(launch)),
            Cut::Sql(_) | Cut::Unswept | Cut::MissingCustody | Cut::NoFault => {}
        }
        let result = live_probe(&fixture, &manager, &store, &installed, golden);
        assert_eq!(
            result.is_ok(),
            complete,
            "{state:?}, migrated={migrate}: {:?}",
            result.err()
        );
        {
            let mut media = manager.media.lock().unwrap();
            assert!(media.disconnect.is_none());
            assert_eq!(std::mem::take(&mut media.effects), &live_effects()[..sent]);
            // A helper's last anonymous descriptor dies with the helper.
            if media.staged {
                assert!(!media.named);
                media.staged = false;
            }
        }
        assert!(manager.hooks.turnover.take().is_none());
        assert_eq!(manager.hooks.unanswered.get(), None);
        assert_eq!(manager.sweeps.take().len(), launches);
        let record = store.read_only(|db| Ok(ledger::reservation(db, PREPARATION)?.unwrap()))?;
        let mut case = Self {
            dir,
            fixture,
            manager,
            installed,
            record,
            state,
            cleanup: None,
            writer: None,
        };
        case.check(&store, state)?;
        Ok(case)
    }

    fn check(&mut self, store: &VmStore, state: State) -> Result<()> {
        let record = self.record;
        let planned = !matches!(state, State::Reserved | State::Cancelled);
        let discharged = matches!(state, State::Receipt | State::Disposed | State::Cancelled);
        let disposed = planned && discharged;
        let phase = match state {
            State::Reserved => Phase::Reserved,
            State::Held(..) | State::Receipt => Phase::Materialized,
            State::Disposed => Phase::Disposed,
            State::Cancelled => Phase::Cancelled,
        };
        let expected = Reservation { phase, ..record };
        store.read_only(|db| {
            assert_eq!(ledger::reservation(db, PREPARATION)?, Some(expected));
            assert_eq!(
                ledger::outstanding(db)?,
                (!matches!(state, State::Disposed | State::Cancelled)).then_some(expected)
            );
            assert_eq!(
                count(db, "SELECT count(*) FROM linux_test_qualification_v1", [])?,
                1
            );
            assert_eq!(record.charge, 8192);
            assert_eq!(disk_bytes(db)?, Some(if discharged { 4096 } else { 12288 }));
            assert_eq!(
                count(
                    db,
                    "SELECT count(*) FROM vm_disk_claims
                WHERE vm=?1 AND activity_id=?2 AND persistent+staging=?3",
                    params![record.vm, record.activity, record.charge]
                )?,
                i64::from(!discharged)
            );
            assert_eq!(
                count(db, "SELECT count(*) FROM discharges", [])?,
                i64::from(discharged)
            );
            assert_eq!(
                count(
                    db,
                    "SELECT count(*) FROM discharges WHERE vm=?1 AND activity=?2 AND bytes=?3",
                    params![record.vm, record.activity, record.charge]
                )?,
                i64::from(discharged)
            );
            let target = assigned(record);
            assert!(
                held_target(db, record.journal)?
                    == matches!(state, State::Held(..)).then_some(target)
            );
            assert_eq!(
                count(db, "SELECT count(*) FROM linux_test_scope_v1", [])?,
                i64::from(planned)
            );
            assert_eq!(
                count(db, "SELECT count(*) FROM linux_test_allocation_v1", [])?,
                i64::from(planned)
            );
            assert_eq!(
                count(db, "SELECT count(*) FROM linux_test_disposal_v1", [])?,
                i64::from(disposed)
            );
            assert_eq!(
                receipt(db, target.allocation.unwrap(), record.journal)?,
                disposed
            );
            if let State::Held(layout, intent) = state {
                let pin = ledger::writer_pin(db, record)?;
                assert_eq!(*self.writer.get_or_insert(pin), pin);
                let identity = (layout != "pending").then_some(OBJECT);
                assert_eq!(
                    count(
                        db,
                        "SELECT count(*) FROM linux_test_allocation_v1
                    WHERE state=?1 AND dispose_intent=?2 AND identity IS ?3 AND held_generation=?4",
                        params![layout, intent, identity, record.slots.disk.generation]
                    )?,
                    1
                );
            }
            let owner: Option<i64> = db.query_row(
                "SELECT cleanup_activity FROM linux_test_qualification_v1 WHERE preparation=?1",
                [record.id],
                |row| row.get(0),
            )?;
            if self.cleanup.is_some() {
                assert_eq!(owner, self.cleanup);
            }
            self.cleanup = owner;
            if let State::Held(_, intent) = state {
                let (recovering, pinned): (bool, Option<i64>) = db.query_row(
                    "SELECT recovering,flat_cleanup_owner FROM linux_test_allocation_v1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                assert_eq!(recovering, pinned.is_some());
                if recovering || intent {
                    assert_eq!(pinned.unwrap(), owner.unwrap());
                }
            }
            if disposed {
                assert_eq!(
                    count(
                        db,
                        "SELECT count(*) FROM activity
                    WHERE id=?1 AND vm=?2 AND action=10 AND status=1 AND cleanup_confirmed=1",
                        params![owner.unwrap(), record.vm]
                    )?,
                    1
                );
                assert_eq!(
                    count(
                        db,
                        "SELECT count(*) FROM linux_test_allocation_v1
                    WHERE state='settled' AND held_generation IS NULL AND operation=?1",
                        [record.operation]
                    )?,
                    1
                );
            }
            Ok(())
        })?;
        self.state = state;
        Ok(())
    }

    fn reopen(&mut self, cut: Cut, effects: &[Effect], after: State) -> Result<()> {
        let clock = PairedClock::open(Box::new(KernelClock))?;
        let store = VmStore::open(self.dir.path(), clock.sample()?.vm().utc_ms)?;
        self.check(&store, self.state)?;
        GuestLedger::open_private(&store).map_err(|refusal| anyhow::anyhow!("{refusal:?}"))?;
        let compatible = !matches!(cut, Cut::MissingCustody);
        let terminal = matches!(self.state, State::Cancelled | State::Disposed);
        let allowed = matches!(after, State::Cancelled | State::Disposed);
        let before = store.read_only(|db| ledger::start_attempt(db, PREPARATION))?;
        // Evidence of helpers only counts on the boot that ran them. A launch
        // whose outcome is unknown bars every later one on its own boot.
        let boot = self.fixture.enrollment.boot;
        let ours = before.filter(|(attempt, _)| attempt.boot == boot);
        let unanswered = matches!(ours, Some((_, StartOutcome::Pending)));
        let expected_sweep = if compatible && !terminal && !unanswered {
            let predecessor = if matches!(self.state, State::Held(..)) {
                Some(store.read_only(|db| ledger::writer_pin(db, self.record))?)
                    .filter(|writer| writer.boot == boot)
            } else {
                None
            };
            let last_started = ours.map(|(_, outcome)| {
                match outcome {
                    StartOutcome::Started(helper) => helper,
                    // An unstarted launch still names the last helper that did start.
                    StartOutcome::NotSubmitted => [80 + self.manager.starts.get(); 16],
                    StartOutcome::Pending | StartOutcome::PriorBoot => {
                        panic!("unexpected {outcome:?}")
                    }
                }
            });
            Some(Sweep {
                predecessor,
                last_started,
            })
        } else {
            None
        };
        cut.arm(&store)?;
        let manager = &self.manager;
        let unswept = matches!(cut, Cut::Unswept);
        if let Cut::Wire(fault) = cut {
            manager.media.lock().unwrap().disconnect = Some(fault);
        }
        manager.hooks.unswept.set(unswept);
        let starts = manager.starts.get();
        let published = PublishedWriter::default();
        let mut service = Custody {
            probe: manager.assignment.scope,
            owner: manager.assignment.enrollment.owner,
            store: &store,
            enrollment: &self.fixture.enrollment,
            manager,
            slot: SessionSlot::default(),
            published: &published,
            installed: compatible.then_some((&self.installed, &clock)),
        };
        let by = Instant::now() + Duration::from_secs(5);
        let result = service.bootstrap(None, by);
        assert_eq!(
            result.is_ok(),
            allowed,
            "{:?} -> {after:?}: {:?}",
            self.state,
            result.err()
        );
        assert_eq!(published.get().is_ok(), allowed);
        service.slot.retire(|link| manager.drain(link, by))?;
        assert_eq!(
            manager.starts.get() - starts,
            u8::from(expected_sweep.is_some() && !unswept) + u8::from(allowed)
        );
        assert_eq!(manager.sweeps.take(), expected_sweep.as_slice());
        let latest = store.read_only(|db| ledger::start_attempt(db, PREPARATION))?;
        if expected_sweep.is_some() {
            let (attempt, outcome) = latest.unwrap();
            let expected = if unswept {
                StartOutcome::NotSubmitted
            } else {
                StartOutcome::Started([81 + starts; 16])
            };
            assert_eq!(outcome, expected);
            if let Some((prior, _)) = before {
                assert_ne!(attempt.challenge, prior.challenge);
            }
            assert!(
                manager.hooks.survivor.borrow().is_none(),
                "a helper outlived the sweep"
            );
        } else {
            assert_eq!(latest, before);
        }
        {
            let mut media = manager.media.lock().unwrap();
            assert!(media.disconnect.is_none());
            assert_eq!(std::mem::take(&mut media.effects), effects);
            if allowed {
                assert!(!media.named && !media.staged);
                assert_eq!((media.bytes, media.residual_bytes), (0, 0));
            }
        }
        self.check(&store, after)
    }

    fn read<T>(&self, read: impl FnOnce(&rusqlite::Connection) -> Result<T>) -> Result<T> {
        let clock = PairedClock::open(Box::new(KernelClock))?;
        VmStore::open(self.dir.path(), clock.sample()?.vm().utc_ms)?.read_only(|db| read(db))
    }

    /// The host restarts: no helper survives and every later session runs on a new boot.
    fn reboot(&mut self) {
        let enrollment = &mut self.fixture.enrollment;
        enrollment.boot = [0x7b; 16];
        let pin = &mut self.manager.assignment.enrollment;
        pin.boot = enrollment.boot;
        pin.binding = enrollment.binding();
        self.manager.hooks.survivor.take();
    }

    fn assert_pinned(&self, expected: bool) -> Result<()> {
        let now = PairedClock::open(Box::new(KernelClock))?
            .sample()?
            .vm()
            .utc_ms;
        VmStore::open(self.dir.path(), now)?.read_only(|db| {
            assert_eq!(
                count(
                    db,
                    "SELECT count(*) FROM linux_test_allocation_v1
                WHERE recovering=1 AND flat_cleanup_owner=?1",
                    [self.cleanup.unwrap()]
                )?,
                i64::from(expected)
            );
            Ok(())
        })
    }

    fn replay(&mut self, unlinks: usize, syncs: usize) -> Result<()> {
        assert!(matches!(self.state, State::Cancelled | State::Disposed));
        for _ in 0..2 {
            self.reopen(Cut::NoFault, &[], self.state)?;
            let media = self.manager.media.lock().unwrap();
            assert_eq!((media.unlinks, media.syncs), (unlinks, syncs));
        }
        Ok(())
    }
}

use Cut::{Bind, MissingCustody, NoFault, Sql, Unanswered, Unswept, Wire};
use Disconnect::{After, AfterUnlink, Before, PartialWrite};
use State::{Cancelled, Disposed, Held, Receipt, Reserved};

#[test]
fn v24_preplan_cancels_once_without_storage_even_after_lost_baseline_reply() -> Result<()> {
    for migrate in [false, true] {
        for (cut, sent) in [
            (Sql("BEFORE INSERT ON linux_test_qualification_start_v1"), 1),
            (Wire(After(BASELINE)), 2),
            (Sql("AFTER INSERT ON linux_test_allocation_v1"), 2),
        ] {
            let mut case = Case::start(migrate, cut, sent, Reserved)?;
            case.reopen(MissingCustody, &[], Reserved)?;
            case.reopen(NoFault, &[], Cancelled)?;
            case.replay(0, 0)?;
        }
    }
    Ok(())
}

#[test]
fn v24_live_plan_and_publication_cuts_never_repeat_probe_dispatch() -> Result<()> {
    for migrate in [false, true] {
        for (cut, sent, layout, named) in [
            (
                Sql(
                    "BEFORE UPDATE OF state ON linux_test_allocation_v1 WHEN NEW.state='identified'",
                ),
                4,
                "pending",
                false,
            ),
            (Wire(Before(Effect::StageFlat)), 3, "pending", false),
            (Wire(After(Effect::StageFlat)), 3, "pending", false),
            (
                Sql("BEFORE UPDATE OF state ON linux_test_allocation_v1 WHEN NEW.state='linking'"),
                4,
                "identified",
                false,
            ),
            (Wire(Before(PUBLISH)), 5, "linking", false),
            (Wire(After(PUBLISH)), 5, "linking", true),
            (Wire(PartialWrite), 6, "active", true),
        ] {
            let state = Held(layout, false);
            let mut case = Case::start(migrate, cut, sent, state)?;
            {
                let media = case.manager.media.lock().unwrap();
                assert_eq!(media.named, named);
                assert_eq!(media.bytes, if layout == "active" { 2048 } else { 0 });
            }
            case.reopen(MissingCustody, &[], state)?;
            case.reopen(
                NoFault,
                &[INSPECT, if named { REMOVE } else { SYNC }],
                Disposed,
            )?;
            case.replay(usize::from(named), 1)?;
        }
    }
    Ok(())
}

#[test]
fn v24_reopens_each_cleanup_cut_with_the_same_owner_and_a_fresh_sweep() -> Result<()> {
    for migrate in [false, true] {
        for (cut, sent, layout) in [
            (Wire(After(PUBLISH)), 5, "linking"),
            (Wire(PartialWrite), 6, "active"),
        ] {
            let state = Held(layout, false);
            let mut case = Case::start(migrate, cut, sent, state)?;
            // Designation commits separately from the recovering pin. Refuse
            // each next step, preserving all earlier commits on disk.
            case.reopen(
                Sql("BEFORE UPDATE OF cleanup_activity ON linux_test_qualification_v1"),
                &[],
                state,
            )?;
            assert_eq!(case.cleanup, None);
            case.reopen(
                Sql("BEFORE UPDATE OF recovering ON linux_test_allocation_v1"),
                &[],
                state,
            )?;
            case.assert_pinned(false)?;
            case.reopen(Sql("BEFORE INSERT ON linux_test_grant_v1"), &[], state)?;
            case.assert_pinned(true)?;
            case.reopen(Wire(After(INSPECT)), &[INSPECT], state)?;
            case.reopen(
                Sql("BEFORE UPDATE OF dispose_intent ON linux_test_allocation_v1"),
                &[INSPECT],
                state,
            )?;
            let intent = Held(layout, true);
            case.reopen(Wire(Before(REMOVE)), &[INSPECT, REMOVE], intent)?;
            assert!(case.manager.media.lock().unwrap().named);
            case.reopen(Wire(AfterUnlink), &[INSPECT, REMOVE], intent)?;
            {
                let mut media = case.manager.media.lock().unwrap();
                assert!(!media.named);
                assert_eq!((media.unlinks, media.syncs), (1, 0));
                media.residual_bytes = 1;
            }
            // The leaf is gone, but the independent usage is not yet zero.
            case.reopen(NoFault, &[INSPECT], intent)?;
            case.manager.media.lock().unwrap().residual_bytes = 0;
            case.reopen(Wire(Before(SYNC)), &[INSPECT, SYNC], intent)?;
            case.reopen(Wire(After(SYNC)), &[INSPECT, SYNC], intent)?;
            case.reopen(
                Sql("AFTER DELETE ON vm_disk_claims"),
                &[INSPECT, SYNC],
                intent,
            )?;
            case.reopen(Sql("BEFORE UPDATE OF phase ON linux_test_qualification_v1 WHEN NEW.phase='disposed'"),
                &[INSPECT, SYNC], Receipt)?;
            case.reopen(NoFault, &[], Disposed)?;
            case.replay(1, 3)?;
        }
    }
    Ok(())
}

#[test]
fn v24_lost_removal_and_terminal_replies_do_not_repeat_unlink_or_discharge() -> Result<()> {
    for migrate in [false, true] {
        let mut lost = Case::start(migrate, Wire(After(REMOVE)), 9, Held("active", true))?;
        lost.reopen(NoFault, &[INSPECT, SYNC], Disposed)?;
        lost.replay(1, 2)?;

        let mut receipt = Case::start(
            migrate,
            Sql("BEFORE UPDATE OF phase ON linux_test_qualification_v1 WHEN NEW.phase='disposed'"),
            9,
            Receipt,
        )?;
        receipt.reopen(MissingCustody, &[], Receipt)?;
        receipt.reopen(NoFault, &[], Disposed)?;
        receipt.replay(1, 1)?;

        // Discard the completed request and all session state before reopening.
        Case::start(migrate, NoFault, 9, Disposed)?.replay(1, 1)?;
    }
    Ok(())
}

#[test]
fn v24_rechecks_unexplained_absence_and_independent_usage_on_every_open() -> Result<()> {
    for migrate in [false, true] {
        let active = Held("active", false);
        let mut case = Case::start(migrate, Wire(PartialWrite), 6, active)?;
        // A matching identity alone cannot justify unlink when independently
        // measured charge exceeds the allocation at the named leaf.
        case.manager.media.lock().unwrap().residual_bytes = 1;
        case.reopen(NoFault, &[INSPECT], active)?;
        {
            let mut media = case.manager.media.lock().unwrap();
            assert!(media.named);
            media.residual_bytes = 0;
            media.named = false;
            media.bytes = 0;
        }
        for _ in 0..2 {
            case.reopen(NoFault, &[INSPECT], active)?;
        }
        // A zero-byte anonymous object is still an outstanding liability.
        let pending = Held("pending", false);
        let mut anonymous = Case::start(migrate, Wire(After(Effect::StageFlat)), 3, pending)?;
        anonymous.manager.media.lock().unwrap().staged = true;
        anonymous.reopen(NoFault, &[INSPECT], pending)?;
        anonymous.manager.media.lock().unwrap().staged = false;
        anonymous.reopen(NoFault, &[INSPECT, SYNC], Disposed)?;
        anonymous.replay(0, 1)?;
    }
    Ok(())
}
