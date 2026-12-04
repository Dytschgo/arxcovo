//! Clone staging, publication, expiry and disposal.

use super::super::super::disposal::tests::CLAIM;
use super::*;
use crate::vm::reaper::CleanupWork;
use crate::vm::runtime::{Quiesced, ReaperRuntime};

/// I05/T07: a same-request replay returns the first receipt and no worker.
fn replay(fx: &SweepFixture, golden: &Golden, key: u16, ttl: u64) -> OperationRef {
    match fx
        .ctl()
        .admit_linked_clone(
            clone_request(golden, key, ttl, CLONE_CLAIM),
            host(),
            resources(),
            golden.slots,
            golden.evidence,
        )
        .unwrap()
        .unwrap()
    {
        CloneAdmission::Existing(operation) => operation,
        CloneAdmission::Fresh(..) => panic!("a replay must not admit fresh work"),
    }
}

/// T25/T26/I05/I18: the verified overlay and VARS publish once, under the
/// held golden, with the initial clean epoch, the admitted lease and the
/// single peak claim. A replay returns the same receipt and mints nothing.
#[tokio::test]
async fn clone_publishes_only_the_verified_pair_under_the_held_golden() {
    let fx = SweepFixture::new();
    let golden = seal_golden(&fx, 1);
    let source = FakeSource::new(Instant::now());
    let run = Run::new(&fx, &source);
    let admitted = admit(&fx, &golden, 1, TTL);
    let expires = NOW + i64::try_from(TTL * 1_000).unwrap();
    // T09: a client retry while the daemon stages gets the same receipt and
    // adds no work or charge.
    let during = Cell::new(None);
    let retry = || {
        during.set(Some((
            replay(&fx, &golden, 1, TTL).id,
            claims(&fx, admitted.vm),
        )));
    };
    let mut case = Case::new(&fx, &golden, Mode::Clean);
    case.before_vars = &retry;
    let (status, writes, seen) = case.stage(&run, &admitted).await;
    assert_eq!(status.unwrap(), Status::Succeeded);
    assert_eq!(writes, 1);
    assert_eq!(during.get(), Some((admitted.operation.id, 1)));
    // Publication happened under every hold.
    assert_eq!(seen.golden_lease_free, Some(false));
    assert_eq!(seen.clone_lease_free, Some(false));
    assert_eq!(seen.golden_writable, Some(false));
    assert_eq!(seen.overlay_writable, Some(false));
    assert_eq!(seen.vars_writable, Some(false));
    let generation = admitted.slots.disk.generation;
    let (active, release, expiry, verified) = fx
        .store()
        .transact(|db| {
            Ok((
                store::count(
                    db,
                    "SELECT count(*) FROM vm_generations WHERE id=?1 AND active=1",
                    [generation],
                )?,
                store::count(
                    db,
                    "SELECT count(*) FROM vm_snapshot_release WHERE generation=?1 AND epoch=?1
                     AND disposition='clean'",
                    [generation],
                )?,
                db.query_row(
                    "SELECT expires_ms FROM vm_instances WHERE id=?1 AND state=1",
                    [admitted.vm],
                    |row| row.get::<_, i64>(0),
                )?,
                [
                    store::native::leaf(db, admitted.slots.disk)?,
                    store::native::leaf(db, admitted.slots.vars)?,
                ],
            ))
        })
        .unwrap();
    assert_eq!((active, release, expiry), (1, 1, expires));
    assert!(
        verified
            .iter()
            .all(|leaf| matches!(leaf, Leaf::Verified(..)))
    );
    assert_eq!(claims(&fx, admitted.vm), 1);
    assert_eq!(
        count(
            &fx,
            "SELECT persistent FROM vm_disk_claims WHERE vm=?1",
            admitted.vm
        ),
        i64::try_from(CLONE_CLAIM).unwrap()
    );
    let overlay = std::fs::read(fx.slot_file(admitted.slots.disk)).unwrap();
    assert_eq!(
        crate::vm::qemu_img::inspect_header(&overlay, Some(&golden_backing(&fx, &golden))),
        Ok(SIZE)
    );
    assert_eq!(
        std::fs::read(fx.slot_file(admitted.slots.vars)).unwrap(),
        GOLDEN_VARS
    );
    assert_golden_intact(&fx, &golden);

    assert_replay_mints_nothing(&fx, &golden, &admitted, generation, &run);
}

fn assert_replay_mints_nothing(
    fx: &SweepFixture,
    golden: &Golden,
    admitted: &Admitted,
    generation: Id,
    run: &Run<'_>,
) {
    let first = admitted.operation.id;
    assert_eq!(replay(fx, golden, 1, TTL).id, first);
    assert_eq!(
        count(
            fx,
            "SELECT count(*) FROM vm_instances WHERE id<>?1",
            admitted.vm
        ),
        0
    );
    assert_eq!(claims(fx, admitted.vm), 1);
    assert!(
        run.issuer
            .intent(
                &admitted.worker,
                NativeTarget {
                    generation,
                    writer_epoch: None,
                },
                &run.cancel,
            )
            .is_err(),
        "a worker mints one intent"
    );
    assert_admission_closed();
}

/// A reaper whose independent quiesce cannot confirm release.
struct UnconfirmedReaper;

impl ReaperRuntime for UnconfirmedReaper {
    fn quiesce(&self, _: &CleanupWork, _: Instant) -> Quiesced {
        Quiesced::Unconfirmed
    }

    fn graceful_stop(&self, _: &CleanupWork, _: Instant) -> StopDisposition {
        StopDisposition::ChargedQuarantine
    }

    fn force_reap(&self, _: &CleanupWork, _: Instant) -> StopDisposition {
        StopDisposition::ChargedQuarantine
    }
}

/// T21/T22/T24/T27/I08: a refused or unproven helper never publishes.
/// Every hold is dropped before the failure settles, the claim stays until
/// the reaper's independent quiesce and the shared disposal retire the exact
/// staging objects, and a replay returns the first (failed) receipt.
#[tokio::test]
async fn refused_helper_settles_after_holds_drop_and_retires_through_disposal() {
    for (index, mode) in [
        Mode::ExitNonzero,
        Mode::NoRelease,
        Mode::WrongInputs,
        Mode::CancelAfterRelease,
        Mode::WrongBacking,
    ]
    .into_iter()
    .enumerate()
    {
        let fx = SweepFixture::new();
        let golden = seal_golden(&fx, 2);
        let source = FakeSource::new(Instant::now());
        let run = Run::new(&fx, &source);
        let key = 2 + u16::try_from(index).unwrap();
        let admitted = admit(&fx, &golden, key, TTL);
        let (status, writes, seen) = Case::new(&fx, &golden, mode).stage(&run, &admitted).await;
        assert_eq!(status.unwrap(), Status::Interrupted, "{mode:?}");
        assert_eq!(writes, 1, "{mode:?}: the helper ran once");
        assert_eq!(
            seen.golden_lease_free,
            Some(true),
            "{mode:?}: golden released first"
        );
        assert_eq!(
            seen.clone_lease_free,
            Some(true),
            "{mode:?}: staging released first"
        );
        let generation = admitted.slots.disk.generation;
        assert!(exists(&fx.slot_file(admitted.slots.disk)), "{mode:?}");
        assert!(
            !exists(&fx.slot_file(admitted.slots.vars)),
            "{mode:?}: no VARS copy"
        );
        assert_eq!(claims(&fx, admitted.vm), 1, "{mode:?}: claim retained");
        let cause: bool = fx
            .store()
            .transact(|db| {
                Ok(db.query_row(
                    "SELECT failure_reason=?2 AND status<>0 FROM vm_operations WHERE activity_id=?1",
                    rusqlite::params![
                        admitted.operation.receipt.activity_id,
                        FailureReason::CloneFailed as i64
                    ],
                    |row| row.get(0),
                )?)
            })
            .unwrap();
        assert!(
            cause,
            "{mode:?}: the receipt settled with its failure cause"
        );
        if mode == Mode::NoRelease {
            // Unproven release: the reaper cannot quiesce, nothing retires.
            fx.clock.advance(0, 900);
            let ledger = LedgerDisposal { store: fx.store() };
            let guards = GenerationGuards::default();
            let custody = fx.disposal(&ledger, &guards);
            assert!(fx.ctl().sweep_with(&UnconfirmedReaper, &custody).unwrap());
            assert_eq!(claims(&fx, admitted.vm), 1);
            assert!(exists(&fx.slot_file(admitted.slots.disk)));
        }
        assert_eq!(
            replay(&fx, &golden, key, TTL).id,
            admitted.operation.id,
            "{mode:?}"
        );
        assert!(sweep_until_retired(&fx, admitted.vm), "{mode:?}");
        assert!(
            !exists(&fx.gen_dir(generation)),
            "{mode:?}: directory retired"
        );
        assert_eq!(claims(&fx, admitted.vm), 0, "{mode:?}: claim freed");
        assert_eq!(
            count(
                &fx,
                "SELECT count(*) FROM vm_native_generations WHERE generation=?1",
                generation
            ),
            0
        );
        assert_eq!(
            replay(&fx, &golden, key, TTL).id,
            admitted.operation.id,
            "{mode:?}"
        );
        assert_golden_intact(&fx, &golden);
        drop(run);
        assert_admission_closed();
    }
}

/// Fails the identity checkpoint of one slot role after its create-new, so
/// the leaf is present and unidentified (the irreducible window, I15).
struct LoseIdentity<'a> {
    inner: LedgerCheckpoints<'a>,
    role: &'static str,
}

impl CustodyCheckpoints for LoseIdentity<'_> {
    fn intend_workspace(&self, g: Id, p: FileIdentity) -> Result<Option<FileIdentity>, Q> {
        self.inner.intend_workspace(g, p)
    }
    fn workspace_directory(&self, g: Id, d: FileIdentity) -> Result<(), Q> {
        self.inner.workspace_directory(g, d)
    }
    fn workspace_bound(&self, b: WorkspaceBinding) -> Result<(), Q> {
        self.inner.workspace_bound(b)
    }
    fn confirm_bound(&self, b: WorkspaceBinding) -> Result<(), Q> {
        self.inner.confirm_bound(b)
    }
    fn workspace_intent_settled(
        &self,
        g: Id,
        l: store::native::WorkspaceLeaf,
        p: store::native::Presence,
    ) -> Result<(), Q> {
        self.inner.workspace_intent_settled(g, l, p)
    }
    fn confirm_start_pair(&self, b: WorkspaceBinding, p: StartPair) -> Result<(), Q> {
        self.inner.confirm_start_pair(b, p)
    }
    fn intend_slot(&self, b: WorkspaceBinding, s: ArtifactSlot) -> Result<(), Q> {
        self.inner.intend_slot(b, s)
    }
    fn slot_identified(
        &self,
        b: WorkspaceBinding,
        s: ArtifactSlot,
        i: FileIdentity,
    ) -> Result<(), Q> {
        if s.role == self.role {
            return Err(PATH);
        }
        self.inner.slot_identified(b, s, i)
    }
    fn confirm_identified(
        &self,
        b: WorkspaceBinding,
        s: ArtifactSlot,
        i: FileIdentity,
    ) -> Result<(), Q> {
        self.inner.confirm_identified(b, s, i)
    }
    fn slot_verified(
        &self,
        b: WorkspaceBinding,
        s: ArtifactSlot,
        e: ArtifactEvidence,
    ) -> Result<(), Q> {
        self.inner.slot_verified(b, s, e)
    }
    fn slot_intent_settled(&self, b: WorkspaceBinding, s: ArtifactSlot, p: bool) -> Result<(), Q> {
        self.inner.slot_intent_settled(b, s, p)
    }
}

/// I15/I18/T27/T33 restart: a failure after the first verified leaf, or a
/// lost settlement, rolls back and retires the exact claim and files across
/// a restart with no volatile state. An unidentified present leaf keeps the
/// claim charged and is never deleted.
#[tokio::test]
async fn failure_after_the_first_leaf_retires_across_restart_and_unknown_stays_charged() {
    // (a) The VARS write fails after its identity is durable.
    {
        let mut fx = SweepFixture::new();
        let golden = seal_golden(&fx, 3);
        let source = FakeSource::new(Instant::now());
        let admitted = {
            let run = Run::new(&fx, &source);
            let admitted = admit(&fx, &golden, 10, TTL);
            let mut case = Case::new(&fx, &golden, Mode::Clean);
            let fault = || WRITE_FAULT.set(Some(WriteFault::Partial));
            case.before_vars = &fault;
            let (status, ..) = case.stage(&run, &admitted).await;
            WRITE_FAULT.set(None);
            assert_eq!(status.unwrap(), Status::Interrupted);
            admitted.vm
        };
        let vm = admitted;
        let leaf = |fx: &SweepFixture, role| {
            fx.store()
                .transact(|db| {
                    let slot: ArtifactSlot = db.query_row(
                        "SELECT g.id,a.object_key FROM vm_generations g JOIN vm_artifacts a
                         ON a.generation_id=g.id WHERE g.vm_id=?1 AND a.role=?2",
                        rusqlite::params![vm, role],
                        |row| {
                            Ok(ArtifactSlot {
                                generation: row.get(0)?,
                                role: if role == "disk" { "disk" } else { "vars" },
                                key: row.get(1)?,
                            })
                        },
                    )?;
                    store::native::leaf(db, slot)
                })
                .unwrap()
        };
        assert!(matches!(leaf(&fx, "disk"), Leaf::Verified(..)));
        assert!(matches!(leaf(&fx, "vars"), Leaf::Identified(..)));
        fx.reopen();
        assert!(
            sweep_until_retired(&fx, vm),
            "known staging retires after restart"
        );
        assert_eq!(claims(&fx, vm), 0);
        assert_golden_intact(&fx, &golden);
        assert_admission_closed();
    }
    // (b) The settlement is lost before it commits: the pending receipt
    // stays visible and restart recovery retires the staged clone. With a
    // lost reply after the commit, the published clone survives restart.
    for fault in [SettleFault::BeforeCommit, SettleFault::AfterCommit] {
        let mut fx = SweepFixture::new();
        let golden = seal_golden(&fx, 4);
        let source = FakeSource::new(Instant::now());
        let (vm, slots) = {
            let run = Run::new(&fx, &source);
            let admitted = admit(&fx, &golden, 11, TTL);
            let mut case = Case::new(&fx, &golden, Mode::Clean);
            case.settle_fault = Some(fault);
            let (status, ..) = case.stage(&run, &admitted).await;
            assert!(status.is_err(), "{fault:?}: reported once, never resettled");
            let pending = count(
                &fx,
                "SELECT count(*) FROM activity WHERE vm=?1 AND status=0 AND action=1",
                admitted.vm,
            );
            assert_eq!(
                pending,
                i64::from(fault == SettleFault::BeforeCommit),
                "{fault:?}"
            );
            (admitted.vm, admitted.slots)
        };
        fx.reopen();
        if fault == SettleFault::BeforeCommit {
            assert!(
                sweep_until_retired(&fx, vm),
                "restart recovery retires the clone"
            );
            assert!(!exists(&fx.gen_dir(slots.disk.generation)));
            assert_eq!(claims(&fx, vm), 0);
        } else {
            assert!(fx.sweep(None));
            assert_eq!(
                count(
                    &fx,
                    "SELECT count(*) FROM vm_instances WHERE id=?1 AND state=1",
                    vm
                ),
                1,
                "the committed clone survives restart"
            );
            assert_eq!(claims(&fx, vm), 1);
            assert!(exists(&fx.slot_file(slots.disk)) && exists(&fx.slot_file(slots.vars)));
        }
        assert_golden_intact(&fx, &golden);
        assert_admission_closed();
    }
    // (c) The VARS identity is lost after its create-new: unknown present.
    {
        let mut fx = SweepFixture::new();
        let golden = seal_golden(&fx, 5);
        let source = FakeSource::new(Instant::now());
        let (vm, slots) = {
            let run = Run::new(&fx, &source);
            let admitted = admit(&fx, &golden, 12, TTL);
            let losing = LoseIdentity {
                inner: LedgerCheckpoints {
                    store: fx.store(),
                    origin: Origin::Clone,
                },
                role: "vars",
            };
            let mut case = Case::new(&fx, &golden, Mode::Clean);
            case.ledger = Some(&losing);
            let (status, ..) = case.stage(&run, &admitted).await;
            assert_eq!(status.unwrap(), Status::Interrupted);
            (admitted.vm, admitted.slots)
        };
        let vars = || {
            fx.store()
                .transact(|db| store::native::leaf(db, slots.vars))
                .unwrap()
        };
        assert_eq!(vars(), Leaf::Unidentified);
        assert!(exists(&fx.slot_file(slots.vars)));
        assert!(
            !sweep_until_retired(&fx, vm),
            "unknown present stays charged"
        );
        fx.reopen();
        assert!(!sweep_until_retired(&fx, vm), "and across restart");
        assert_eq!(claims(&fx, vm), 1);
        assert!(exists(&fx.slot_file(slots.vars)), "never deleted");
        assert!(exists(&fx.lease_file(slots.vars.generation)));
        assert_golden_intact(&fx, &golden);
        assert_admission_closed();
    }
}

/// T12/T25/I06: a stale permit, a substituted backing or a changed golden
/// writes nothing, and the failure still retires through disposal.
#[tokio::test]
async fn stale_permit_or_wrong_backing_writes_nothing() {
    // Changed golden content: refused before any clone workspace exists.
    {
        let fx = SweepFixture::new();
        let golden = seal_golden(&fx, 6);
        let source = FakeSource::new(Instant::now());
        let run = Run::new(&fx, &source);
        let admitted = admit(&fx, &golden, 20, TTL);
        let mut changed = unbacked_qcow2_header(SIZE);
        changed[200] = 1;
        std::fs::write(fx.slot_file(golden.slots.disk), &changed).unwrap();
        let (status, writes, _) = Case::new(&fx, &golden, Mode::Clean)
            .stage(&run, &admitted)
            .await;
        assert_eq!(status.unwrap(), Status::Interrupted);
        assert_eq!(writes, 0);
        let generation = admitted.slots.disk.generation;
        assert!(
            !exists(&fx.gen_dir(generation)),
            "no clone write under a wrong golden"
        );
        assert!(matches!(
            fx.store()
                .transact(|db| store::native::disposal::generation_state(db, generation))
                .unwrap(),
            GenerationState::Unreserved { .. }
        ));
        assert!(sweep_until_retired(&fx, admitted.vm));
        assert_eq!(claims(&fx, admitted.vm), 0);
        assert_admission_closed();
    }
    // Admission refuses tampered sealed evidence; the held golden is the
    // controller's admitted sealed golden, and only in its own bound scope.
    {
        let fx = SweepFixture::new();
        let golden = seal_golden(&fx, 7);
        let other = seal_golden(&fx, 17);
        let mut wrong = golden.evidence;
        wrong[0].pin.sha256[0] ^= 1;
        assert!(matches!(
            fx.ctl()
                .admit_linked_clone(
                    clone_request(&golden, 21, TTL, CLONE_CLAIM),
                    host(),
                    resources(),
                    golden.slots,
                    wrong,
                )
                .unwrap(),
            Err(Refusal::NotFound)
        ));
        let admitted = admit(&fx, &golden, 22, TTL);
        let sealed = fx
            .ctl()
            .admitted_sealed_golden(&admitted.worker)
            .unwrap()
            .unwrap();
        assert_eq!(
            (sealed.slots(), sealed.evidence(), sealed.retained()),
            (golden.slots, golden.evidence, CLONE_CLAIM)
        );
        let ledger = LedgerCheckpoints {
            store: fx.store(),
            origin: Origin::Clone,
        };
        let hold_in = |scope| {
            HeldGolden::hold(
                &fx.production,
                fx.owner_sid().0,
                &ledger,
                scope,
                &sealed,
                Instant::now() + Duration::from_secs(30),
                &|| false,
            )
            .map(drop)
        };
        assert_eq!(hold_in(golden.scope), Ok(()), "positive control");
        assert_eq!(hold_in(other.scope), Err(PATH), "another golden's scope");
        assert_admission_closed();
    }
    // Stale permits: cancellation, an expired worker, or a substituted plan
    // at consumption.
    for (index, stale) in ["cancel", "deadline", "substitute"].into_iter().enumerate() {
        let fx = SweepFixture::new();
        let golden = seal_golden(&fx, 8);
        let source = FakeSource::new(Instant::now());
        let run = Run::new(&fx, &source);
        let admitted = admit(&fx, &golden, 30 + u16::try_from(index).unwrap(), TTL);
        let cancel = || run.cancel.cancel();
        let expire = || fx.clock.advance(0, 600);
        let mut case = Case::new(
            &fx,
            &golden,
            if stale == "substitute" {
                Mode::SubstitutedBacking
            } else {
                Mode::Clean
            },
        );
        case.before_consume = match stale {
            "cancel" => &cancel,
            "deadline" => &expire,
            _ => &|| {},
        };
        let (status, writes, _) = case.stage(&run, &admitted).await;
        assert_eq!(writes, 0, "{stale}: no write without a consumed permit");
        assert_eq!(status.unwrap(), Status::Interrupted, "{stale}");
        assert!(sweep_until_retired(&fx, admitted.vm), "{stale}");
        assert_eq!(claims(&fx, admitted.vm), 0, "{stale}");
        assert_golden_intact(&fx, &golden);
        assert_admission_closed();
    }
}

/// T26/I18: the ledger publishes only the pair its custody verified.
#[tokio::test]
async fn publication_requires_the_ledger_verified_pair() {
    let fx = SweepFixture::new();
    let golden = seal_golden(&fx, 9);
    let source = FakeSource::new(Instant::now());
    let run = Run::new(&fx, &source);
    let admitted = admit(&fx, &golden, 40, TTL);
    let mut case = Case::new(&fx, &golden, Mode::Clean);
    let altered = |mut pair: [ArtifactEvidence; 2]| {
        pair[1].pin.sha256[0] ^= 1;
        pair
    };
    case.tamper = Some(&altered);
    let (status, ..) = case.stage(&run, &admitted).await;
    assert_eq!(status.unwrap(), Status::Interrupted);
    assert_eq!(
        count(
            &fx,
            "SELECT count(*) FROM vm_instances WHERE id=?1 AND state=1",
            admitted.vm
        ),
        0
    );
    assert!(sweep_until_retired(&fx, admitted.vm));
    assert_eq!(claims(&fx, admitted.vm), 0);
    assert_golden_intact(&fx, &golden);
    assert_admission_closed();
}

/// T35: an extension committed while the clone stages moves its cutoff and
/// replays its original end. Once expiry claims the staging clone, the
/// extension is refused, no later checkpoint lands, and the claim retires.
#[tokio::test]
async fn extension_races_the_claimed_staging_expiry() {
    // Extension before the claim: publication carries the extended lease.
    {
        let fx = SweepFixture::new();
        let golden = seal_golden(&fx, 10);
        let source = FakeSource::new(Instant::now());
        let run = Run::new(&fx, &source);
        let admitted = admit(&fx, &golden, 50, 60);
        let key = fresh_key(0x7777);
        let end = fx
            .ctl()
            .extend_lease("alice", admitted.vm, key, TTL)
            .unwrap()
            .unwrap();
        assert_eq!(end, NOW + i64::try_from(TTL * 1_000).unwrap());
        assert_eq!(
            fx.ctl()
                .extend_lease("alice", admitted.vm, key, 7_200)
                .unwrap(),
            Ok(end),
            "a replay returns the original end"
        );
        let (status, ..) = Case::new(&fx, &golden, Mode::Clean)
            .stage(&run, &admitted)
            .await;
        assert_eq!(status.unwrap(), Status::Succeeded);
        assert_eq!(
            count(
                &fx,
                "SELECT expires_ms FROM vm_instances WHERE id=?1",
                admitted.vm
            ),
            end
        );
        assert_eq!(claims(&fx, admitted.vm), 1, "no new charge from extension");
        assert_admission_closed();
    }
    // Expiry claims the staging clone mid-create: extension is refused and
    // the worker's next checkpoint cannot land.
    {
        let fx = SweepFixture::new();
        let golden = seal_golden(&fx, 11);
        let source = FakeSource::new(Instant::now());
        let run = Run::new(&fx, &source);
        let admitted = admit(&fx, &golden, 51, 60);
        let key = fresh_key(0x7778);
        let claim = || {
            fx.clock.advance(61_000, 0);
            assert!(fx.sweep(None));
            assert_eq!(
                fx.ctl()
                    .extend_lease("alice", admitted.vm, key, TTL)
                    .unwrap(),
                Err(Refusal::CleanupUnconfirmed),
                "a claimed staging clone cannot be extended"
            );
        };
        let mut case = Case::new(&fx, &golden, Mode::Clean);
        case.before_vars = &claim;
        let (status, ..) = case.stage(&run, &admitted).await;
        assert_eq!(status.unwrap(), Status::Interrupted);
        assert!(
            !exists(&fx.slot_file(admitted.slots.vars)),
            "no checkpoint after the claim"
        );
        assert!(sweep_until_retired(&fx, admitted.vm));
        assert_eq!(claims(&fx, admitted.vm), 0);
        assert!(
            fx.ctl()
                .extend_lease("alice", admitted.vm, key, TTL)
                .unwrap()
                .is_err()
        );
        assert_golden_intact(&fx, &golden);
        assert_admission_closed();
    }
}

/// Spec 3 (I18, T25–T27): the overlay plan is bounded by the admitted claim
/// before dispatch, and a verified pair above the retained claim is not
/// published and stays charged until checked disposal.
#[tokio::test]
async fn the_staged_pair_is_bounded_by_the_admitted_claim() {
    // A claim below the overlay plan's peak dispatches nothing.
    {
        let fx = SweepFixture::new();
        let golden = seal_golden(&fx, 46);
        let source = FakeSource::new(Instant::now());
        let run = Run::new(&fx, &source);
        let admitted = admit_with(&fx, &golden, 114, TTL, CLAIM);
        let (status, writes, _) = Case::new(&fx, &golden, Mode::Clean)
            .stage(&run, &admitted)
            .await;
        assert_eq!((status.unwrap(), writes), (Status::Interrupted, 0));
        assert_eq!(claims(&fx, admitted.vm), 1);
        assert!(sweep_until_retired(&fx, admitted.vm));
        assert_eq!(claims(&fx, admitted.vm), 0);
        assert_admission_closed();
    }
    // A verified pair above the retained claim at the publication decision.
    {
        let fx = SweepFixture::new();
        let golden = seal_golden(&fx, 47);
        let source = FakeSource::new(Instant::now());
        let run = Run::new(&fx, &source);
        let admitted = admit(&fx, &golden, 115, TTL);
        let vm = admitted.vm;
        let shrink = || {
            fx.store()
                .transact(|db| {
                    db.execute(
                        "UPDATE vm_disk_claims SET persistent=1024 WHERE vm=?1",
                        [vm],
                    )?;
                    Ok(())
                })
                .unwrap();
        };
        let mut case = Case::new(&fx, &golden, Mode::Clean);
        case.before_settle = &shrink;
        let (status, ..) = case.stage(&run, &admitted).await;
        assert_eq!(status.unwrap(), Status::Interrupted);
        assert_eq!(
            count(
                &fx,
                "SELECT count(*) FROM vm_instances WHERE id=?1 AND state=1",
                vm
            ),
            0
        );
        assert_eq!(claims(&fx, vm), 1, "the rejected clone stays charged");
        assert!(exists(&fx.slot_file(admitted.slots.disk)));
        assert!(sweep_until_retired(&fx, vm));
        assert_eq!(claims(&fx, vm), 0);
        assert_golden_intact(&fx, &golden);
        assert_admission_closed();
    }
}
