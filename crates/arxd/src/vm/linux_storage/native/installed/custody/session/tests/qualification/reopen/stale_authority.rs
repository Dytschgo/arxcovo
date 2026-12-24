//! ADR 0100 "Stale cleanup authority": a substituted predecessor, lease or proof
//! refuses when the same-boot cleanup is activated, and again when a valid sync
//! is confirmed. The storage charge stays held in every case.
use super::*;
use rusqlite::Connection;

/// The bootstrap helper of the interrupted service, never this claim's writer.
const OTHER_HELPER: Id = [81; 16];
const PENDING: State = Held("pending", false);

/// The first cleanup of a held pending claim, interrupted after its inspection.
/// Its lease is a second grant for the same claim and its launch an earlier one.
struct Superseded {
    case: Case,
    lease: Id,
    proof: FenceProof,
}

impl Superseded {
    fn new() -> Result<Self> {
        let mut case = Case::start(false, Wire(After(Effect::StageFlat)), 3, PENDING)?;
        case.reopen(Wire(After(INSPECT)), &[INSPECT], PENDING)?;
        let writer = case.writer.unwrap();
        let (attempt, outcome) = case
            .read(|db| ledger::start_attempt(db, PREPARATION))?
            .unwrap();
        let StartOutcome::Started(helper) = outcome else {
            panic!("the interrupted cleanup was launched")
        };
        let lease = case.read(|db| {
            Ok(db.query_row(
                "SELECT lease FROM linux_test_grant_v1 WHERE alloc_operation=?1 AND lease<>?2",
                params![case.record.operation, writer.lease],
                |row| row.get(0),
            )?)
        })?;
        Ok(Self {
            case,
            lease,
            proof: FenceProof {
                predecessor: writer,
                challenge: attempt.challenge,
                supervisor: attempt.supervisor,
                helper,
            },
        })
    }

    /// Reopen once with one change at one edge. Nothing may be settled.
    fn refuse(mut self, name: &str, edge: Edge, change: Change) -> Result<()> {
        let clock = PairedClock::open(Box::new(KernelClock))?;
        let store = VmStore::open(self.case.dir.path(), clock.sample()?.vm().utc_ms)?;
        let store = Arc::new(store);
        GuestLedger::open_private(&store).map_err(|refusal| anyhow::anyhow!("{refusal:?}"))?;
        let grants = |db: &Connection| count(db, "SELECT count(*) FROM linux_test_grant_v1", []);
        let granted = store.read_only(|db| grants(db))?;
        let applied = Arc::new(Mutex::new(false));
        let (record, lease, earlier) = (self.case.record, self.lease, self.proof);
        let changed = {
            let (store, applied) = (store.clone(), applied.clone());
            move |proof: &mut Option<FenceProof>| {
                *applied.lock().unwrap() = true;
                match change {
                    Change::None => Ok(()),
                    Change::Proof(edit) => {
                        *proof = edit(proof.unwrap(), earlier);
                        Ok(())
                    }
                    Change::Stored(edit) => store.transact(|db| {
                        assert_eq!(edit(db, record, lease, earlier)?, 1);
                        Ok(())
                    }),
                }
            }
        };
        let manager = &mut self.case.manager;
        match edge {
            Edge::Activation => manager.hooks.after_sweep = Some(Box::new(changed)),
            Edge::Confirmation => {
                manager.before_confirmation = Some(Arc::new(move || changed(&mut None)));
            }
        }
        let published = PublishedWriter::default();
        let mut service = Custody {
            probe: manager.assignment.scope,
            owner: manager.assignment.enrollment.owner,
            store: &store,
            enrollment: &self.case.fixture.enrollment,
            manager,
            slot: SessionSlot::default(),
            published: &published,
            installed: Some((&self.case.installed, &clock)),
        };
        let by = Instant::now() + Duration::from_secs(5);
        let result = service.bootstrap(None, by);
        service.slot.retire(|link| manager.drain(link, by))?;
        assert!(*applied.lock().unwrap(), "{name} never reached its edge");

        let valid = matches!(change, Change::None);
        assert_eq!(result.is_ok(), valid, "{name}: {:?}", result.err());
        assert_eq!(published.get().is_ok(), valid, "{name}");
        let effects = std::mem::take(&mut manager.media.lock().unwrap().effects);
        let dispatched: &[Effect] = match edge {
            Edge::Activation if !valid => &[],
            _ => &[INSPECT, SYNC],
        };
        assert_eq!(effects, dispatched, "{name}");
        store.read_only(|db| {
            // A refused activation commits no cleanup lease.
            let refused_early = i64::from(!valid && matches!(edge, Edge::Activation));
            if refused_early == 1 {
                assert_eq!(grants(db)?, granted, "{name}");
            }
            let phase = ledger::reservation(db, PREPARATION)?.unwrap().phase;
            let settled = i64::from(valid);
            assert_eq!(phase == Phase::Disposed, valid, "{name}");
            assert_eq!(
                disk_bytes(db)?,
                Some(if valid { 4096 } else { 12288 }),
                "{name}"
            );
            for table in ["discharges", "linux_test_disposal_v1"] {
                assert_eq!(
                    count(db, &format!("SELECT count(*) FROM {table}"), [])?,
                    settled,
                    "{name}"
                );
            }
            Ok(())
        })
    }
}

#[derive(Clone, Copy)]
enum Edge {
    Activation,
    Confirmation,
}

type Edit = fn(&Connection, Reservation, Id, FenceProof) -> Result<usize>;

#[derive(Clone, Copy)]
enum Change {
    None,
    /// The manager's reply, given the valid proof and the earlier launch's one.
    Proof(fn(FenceProof, FenceProof) -> Option<FenceProof>),
    /// One stored row, given the claim, its second grant and the earlier proof.
    Stored(Edit),
}

/// The stored pin names the claim's second grant and keeps its own generation.
fn second_grant(db: &Connection, claim: Reservation, lease: Id, _: FenceProof) -> Result<usize> {
    Ok(db.execute(
        "UPDATE linux_test_qualification_v1 SET writer_lease=?2 WHERE preparation=?1",
        params![claim.id, lease],
    )?)
}

#[test]
fn a_substituted_predecessor_or_proof_refuses_before_cleanup_activation() -> Result<()> {
    for (name, change) in [
        ("valid", Change::None),
        ("second grant", Change::Stored(second_grant)),
        (
            "other predecessor",
            Change::Proof(|valid, _| {
                let mut other = valid;
                other.predecessor.helper = OTHER_HELPER;
                Some(other)
            }),
        ),
        ("bare fence flag", Change::Proof(|_, _| None)),
        ("earlier launch", Change::Proof(|_, earlier| Some(earlier))),
    ] {
        Superseded::new()?.refuse(name, Edge::Activation, change)?;
    }
    Ok(())
}

#[test]
fn authority_replaced_after_a_valid_dispatch_refuses_the_confirmation() -> Result<()> {
    let changes: [(&str, Edit); 5] = [
        ("second grant", second_grant),
        ("predecessor invocation", |db, claim, _, _| {
            Ok(db.execute(
                "UPDATE linux_test_qualification_v1 SET writer_helper=?2 WHERE preparation=?1",
                params![claim.id, OTHER_HELPER],
            )?)
        }),
        ("pinned writer epoch", |db, claim, _, _| {
            Ok(db.execute(
                "UPDATE linux_test_qualification_v1 SET writer_epoch=writer_epoch-1
                 WHERE preparation=?1",
                [claim.id],
            )?)
        }),
        ("current writer epoch", |db, _, _, _| {
            Ok(db.execute("UPDATE linux_test_writer_v1 SET epoch=epoch+1", [])?)
        }),
        ("earlier launch", |db, claim, _, earlier| {
            Ok(db.execute(
                "UPDATE linux_test_qualification_start_v1 SET challenge=?2,helper=?3
                 WHERE preparation=?1",
                params![claim.id, earlier.challenge, earlier.helper],
            )?)
        }),
    ];
    Superseded::new()?.refuse("valid", Edge::Confirmation, Change::None)?;
    for (name, edit) in changes {
        Superseded::new()?.refuse(name, Edge::Confirmation, Change::Stored(edit))?;
    }
    Ok(())
}
