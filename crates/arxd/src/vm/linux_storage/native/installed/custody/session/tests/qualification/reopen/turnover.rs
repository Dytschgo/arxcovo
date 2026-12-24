//! ADR 0100 "P1 cleanup on reopen", "Start submission across reopen" and "Scope
//! reuse": the cuts around the deliberate turnover from helper A at epoch 2 to
//! helper B at epoch 3, launches whose responder died unanswered, a changed host
//! boot, and the historical scope after its real cleanup.
use super::*;
use rusqlite::types::Value;

const ACTIVE: State = Held("active", false);
/// The second and third helper of a live qualification, after the bootstrap one.
const A: Id = [82; 16];
const B: Id = [83; 16];

#[test]
fn each_turnover_cut_reopens_under_the_writer_of_the_committed_epoch() -> Result<()> {
    let outcome_only = Sql("BEFORE UPDATE OF epoch ON linux_test_writer_v1 WHEN NEW.epoch=3");
    for (cut, writer) in [
        (outcome_only, (A, 2)),
        (Bind(BindFault::Undelivered { alive: true }), (B, 3)),
        (Bind(BindFault::Undelivered { alive: false }), (B, 3)),
        (Bind(BindFault::ReplyLost), (B, 3)),
    ] {
        let mut case = Case::start(false, cut, 7, ACTIVE)?;
        let pin = case.writer.unwrap();
        assert_eq!((pin.helper, pin.epoch), writer);
        // B was launched under every cut, so the next sweep must name it. The
        // reopen itself compares the sweep with this pin and with that launch.
        let attempt = case.read(|db| ledger::start_attempt(db, PREPARATION))?;
        assert_eq!(attempt.unwrap().1, StartOutcome::Started(B));
        case.reopen(MissingCustody, &[], ACTIVE)?;
        case.reopen(Wire(After(INSPECT)), &[INSPECT], ACTIVE)?;
        case.reopen(NoFault, &[INSPECT, REMOVE], Disposed)?;
        case.replay(1, 1)?;
    }
    Ok(())
}

#[test]
fn an_unanswered_launch_bars_its_boot_and_a_new_boot_settles_once() -> Result<()> {
    for (launch, sent, state, effects, after, writes) in [
        (1, 1, Reserved, &[][..], Cancelled, 0),
        (2, 7, ACTIVE, &[INSPECT, REMOVE][..], Disposed, 1),
    ] {
        let mut case = Case::start(false, Unanswered(launch), sent, state)?;
        let pending = case.read(|db| ledger::start_attempt(db, PREPARATION))?;
        assert_eq!(pending.unwrap().1, StartOutcome::Pending);
        // The submitted helper is running, as a late job would be, then gone.
        // Neither says anything about the unanswered launch: no new launch,
        // sweep or effect, the same pending row and the full charge.
        for running in [true, false] {
            assert_eq!(case.manager.hooks.survivor.borrow().is_some(), running);
            case.reopen(NoFault, &[], state)?;
            assert_eq!(
                case.read(|db| ledger::start_attempt(db, PREPARATION))?,
                pending
            );
            case.manager.hooks.survivor.take();
        }
        case.reboot();
        case.reopen(NoFault, effects, after)?;
        case.replay(writes, writes)?;
    }
    Ok(())
}

#[test]
fn a_launch_refused_by_an_incomplete_sweep_dispatches_nothing_and_stays_retryable() -> Result<()> {
    let pending = Held("pending", false);
    let mut case = Case::start(false, Wire(After(Effect::StageFlat)), 3, pending)?;
    for _ in 0..2 {
        case.reopen(Unswept, &[], pending)?;
    }
    case.reopen(NoFault, &[INSPECT, SYNC], Disposed)?;
    case.replay(0, 1)
}

#[test]
fn a_held_plan_from_another_boot_uses_only_the_prior_boot_recovery() -> Result<()> {
    let mut case = Case::start(false, Wire(PartialWrite), 6, ACTIVE)?;
    case.reboot();
    case.reopen(MissingCustody, &[], ACTIVE)?;
    // The predecessor's boot is gone, so no same-boot sweep evidence is asked
    // for, also after this recovery is interrupted on the new boot.
    case.reopen(
        Wire(Before(REMOVE)),
        &[INSPECT, REMOVE],
        Held("active", true),
    )?;
    case.reopen(NoFault, &[INSPECT, REMOVE], Disposed)?;
    case.replay(1, 1)
}

/// Every column of every row, so that nothing about the old probe can change.
fn rows(db: &rusqlite::Connection, table: &str) -> Result<Vec<Vec<Value>>> {
    let mut query = db.prepare(&format!("SELECT * FROM {table}"))?;
    let columns = query.column_count();
    let rows = query.query_map([], |row| (0..columns).map(|at| row.get(at)).collect())?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn history(db: &rusqlite::Connection) -> Result<Vec<Vec<Vec<Value>>>> {
    [
        "linux_test_qualification_v1",
        "linux_test_scope_v1",
        "linux_test_disposal_v1",
        "linux_test_allocation_v1",
        "vm_instances",
        "vm_disk_claims",
    ]
    .map(|table| rows(db, table))
    .into_iter()
    .collect()
}

#[test]
fn a_cleaned_up_scope_and_each_of_its_aliases_refuse_a_fresh_preparation() -> Result<()> {
    let mut case = Case::start(false, Wire(PartialWrite), 6, ACTIVE)?;
    case.reopen(NoFault, &[INSPECT, REMOVE], Disposed)?;
    let used = case.manager.assignment.scope;
    let before = case.read(history)?;
    let fresh = ClaimScope {
        id: [91; 16],
        gid: used.gid + 7,
        anchor: [92; 16],
        ..used
    };
    for (scope, refused) in [
        (used, true),
        (
            ClaimScope {
                gid: used.gid,
                ..fresh
            },
            true,
        ),
        (
            ClaimScope {
                anchor: used.anchor,
                ..fresh
            },
            true,
        ),
        // Nothing but the reused identity stands in the way.
        (fresh, false),
    ] {
        let mut manager = probe_manager(&case.fixture);
        manager.assignment.scope = scope;
        manager.pins.scope.0 = scope.id;
        manager.pins.scope.1 = scope.gid;
        manager.pins.scope.2 = scope.anchor;
        let clock = PairedClock::open(Box::new(KernelClock))?;
        let ctrl = VmController::open(
            case.dir.path(),
            VmPolicy::default(),
            OpenClock(clock.sample()?.vm()),
        )?;
        let store = ctrl.share_native_store();
        let golden = CatalogBinding::read_back(&ctrl, &case.installed, "ubuntu-test")?;
        let next: Id = [72; 16];
        let result = live_probe_with(
            &case.fixture,
            &manager,
            &store,
            &case.installed,
            (golden, probe_request(next)),
            |_, _, _| {},
        );
        assert_eq!(result.is_err(), refused, "{scope:?}: {:?}", result.err());
        let admitted = store.read_only(|db| ledger::reservation(db, next))?;
        assert_eq!(admitted.is_none(), refused);
        if refused {
            // The admission read ran; the reservation itself refused.
            let media = manager.media.lock().unwrap();
            assert_eq!(media.effects, &live_effects()[..1]);
            assert!(manager.sweeps.borrow().is_empty());
            case.check(&store, Disposed)?;
            assert!(store.read_only(|db| history(db))? == before, "{scope:?}");
        }
    }
    Ok(())
}
