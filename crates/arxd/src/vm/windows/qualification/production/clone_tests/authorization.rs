//! Clone worker authority, helper cutoffs and release validation.

use super::super::super::helper::{
    AFTER_REPIN, HELPER_BUDGET, check_helper_lease, helper_deadline,
};
use super::*;
use crate::vm::runtime::OfflineLease;

/// I24: the helper cutoff is the earliest of worker, effect and budget, one
/// tick either side, and an elapsed cutoff precreates nothing.
#[test]
fn helper_cutoff_is_the_earliest_worker_effect_or_budget() {
    let now = Instant::now();
    let tick = Duration::from_millis(1);
    let budget = now + HELPER_BUDGET;
    assert_eq!(helper_deadline(budget + tick, budget + tick, now), budget);
    assert_eq!(
        helper_deadline(budget.checked_sub(tick).unwrap(), budget + tick, now),
        budget.checked_sub(tick).unwrap()
    );
    assert_eq!(
        helper_deadline(budget + tick, budget.checked_sub(tick).unwrap(), now),
        budget.checked_sub(tick).unwrap()
    );
    assert_eq!(helper_deadline(budget, budget, now), budget);

    let fx = SweepFixture::new();
    let golden = seal_golden(&fx, 12);
    let admitted = admit(&fx, &golden, 60, TTL);
    let ledger = LedgerCheckpoints {
        store: fx.store(),
        origin: Origin::Clone,
    };
    let ws = reserve_workspace_under(
        &fx.production,
        fx.owner_sid().0,
        admitted.slots.disk.generation,
        &ledger,
    )
    .unwrap();
    let past = Instant::now();
    assert!(
        ws.prepare_helper(
            admitted.slots.disk,
            &ledger,
            past,
            past + HELPER_BUDGET,
            &|| false
        )
        .is_err()
    );
    assert!(
        ws.prepare_helper(
            admitted.slots.disk,
            &ledger,
            Instant::now() + HELPER_BUDGET,
            Instant::now() + HELPER_BUDGET,
            &|| true
        )
        .is_err()
    );
    let untouched = fx
        .store()
        .transact(|db| store::native::leaf(db, admitted.slots.disk))
        .unwrap();
    assert_eq!(
        untouched,
        Leaf::NeverAttempted,
        "no create intent after the cutoff"
    );
    let prepared = ws
        .prepare_helper(
            admitted.slots.disk,
            &ledger,
            Instant::now() + HELPER_BUDGET * 2,
            Instant::now() + HELPER_BUDGET * 2,
            &|| false,
        )
        .unwrap();
    assert!(prepared.deadline() <= Instant::now() + HELPER_BUDGET);
    assert!(matches!(
        fx.store()
            .transact(|db| store::native::leaf(db, admitted.slots.disk))
            .unwrap(),
        Leaf::Identified(file) if file == prepared.identity().file
    ));
    assert_eq!(
        std::fs::metadata(fx.slot_file(admitted.slots.disk))
            .unwrap()
            .len(),
        0,
        "identified empty before any helper write"
    );
    assert_admission_closed();
}

/// T19: a Mutate plan's offline lease names exactly its held target, and
/// writable inspection stays closed.
#[test]
fn the_helper_lease_names_exactly_the_held_target() {
    let fx = SweepFixture::new();
    let golden = seal_golden(&fx, 13);
    let admitted = admit(&fx, &golden, 70, TTL);
    let ledger = LedgerCheckpoints {
        store: fx.store(),
        origin: Origin::Clone,
    };
    let ws = reserve_workspace_under(
        &fx.production,
        fx.owner_sid().0,
        admitted.slots.disk.generation,
        &ledger,
    )
    .unwrap();
    assert!(
        ws.precreate_helper_target(admitted.slots.vars, &ledger)
            .is_err(),
        "only disk-shaped helper targets"
    );
    let target = ws
        .precreate_helper_target(admitted.slots.disk, &ledger)
        .unwrap();
    let exact = OfflineLease::for_helper(&target);
    // Another held target in another production root: its lease and its
    // target are both foreign to this workspace.
    let fx2 = SweepFixture::new();
    let golden2 = seal_golden(&fx2, 23);
    let admitted2 = admit(&fx2, &golden2, 71, TTL);
    let ledger2 = LedgerCheckpoints {
        store: fx2.store(),
        origin: Origin::Clone,
    };
    let ws2 = reserve_workspace_under(
        &fx2.production,
        fx2.owner_sid().0,
        admitted2.slots.disk.generation,
        &ledger2,
    )
    .unwrap();
    let target2 = ws2
        .precreate_helper_target(admitted2.slots.disk, &ledger2)
        .unwrap();
    let elsewhere = OfflineLease::for_helper(&target2);
    let check = |kind, lease, target| check_helper_lease(kind, lease, &ws, target, &[]);
    assert_eq!(check(PlanKind::Mutate, Some(&exact), Some(&target)), Ok(()));
    assert_eq!(
        check(PlanKind::Mutate, Some(&elsewhere), Some(&target)),
        Err(PATH)
    );
    assert_eq!(
        check(PlanKind::Mutate, Some(&exact), Some(&target2)),
        Err(PATH),
        "a target held for another workspace"
    );
    assert_eq!(
        check(PlanKind::Mutate, Some(&elsewhere), Some(&target2)),
        Err(PATH),
        "a consistent lease and target that are not this workspace's"
    );
    assert_eq!(check(PlanKind::Mutate, None, Some(&target)), Err(PATH));
    assert_eq!(check(PlanKind::Mutate, Some(&exact), None), Err(PATH));
    assert_eq!(
        check(PlanKind::InspectWritable, Some(&exact), None),
        Err(PATH)
    );
    assert_eq!(
        check(PlanKind::InspectWritable, Some(&exact), Some(&target)),
        Err(PATH)
    );
    assert_eq!(check(PlanKind::Boot, None, None), Ok(()));
    assert_eq!(check(PlanKind::Inspect, None, None), Ok(()));
    assert_admission_closed();
}

/// I06: the clone copy permit binds the admitted clone, its own VARS slot
/// and the exact content, once, and refreshes at consumption.
#[test]
fn the_copy_permit_binds_the_clone_slot_content_and_admission() {
    for case in ["negatives", "cancelled", "positive"] {
        let fx = SweepFixture::new();
        let golden = seal_golden(&fx, 14);
        let source = FakeSource::new(Instant::now());
        let run = Run::new(&fx, &source);
        let admitted = admit(&fx, &golden, 80, TTL);
        let intent = run.intent(&admitted);
        let content = golden.evidence[1].pin;
        let vars = admitted.slots.vars;
        match case {
            "negatives" => {
                assert!(
                    intent.copy(admitted.slots.disk, content).is_err(),
                    "VARS only"
                );
                let mut foreign = vars;
                foreign.generation = golden.slots.vars.generation;
                assert!(
                    intent.copy(foreign, content).is_err(),
                    "own generation only"
                );
                let permit = intent.copy(vars, content).unwrap();
                assert!(intent.copy(vars, content).is_err(), "one permit per slot");
                let mut altered = content;
                altered.sha256[0] ^= 1;
                assert!(permit.consume(vars, altered).is_err(), "exact content");
            }
            "cancelled" => {
                let permit = intent.copy(vars, content).unwrap();
                run.cancel.cancel();
                assert!(
                    permit.consume(vars, content).is_err(),
                    "refreshed at consumption"
                );
            }
            _ => {
                let authority = intent
                    .copy(vars, content)
                    .unwrap()
                    .consume(vars, content)
                    .unwrap();
                assert!(authority.names(vars, content));
                assert!(!authority.names(admitted.slots.disk, content));
            }
        }
        assert_admission_closed();
    }
}

/// I08/T20–T24: helper output is separate from release. Output needs a
/// release of exactly the planned inputs with this target as staging, a
/// clean disposition and a final cancellation and cutoff check; a refusal
/// keeps the held proof, an unmatched or missing release is uncertain.
#[test]
fn helper_output_needs_a_matched_clean_release_and_a_final_check() {
    let fx = SweepFixture::new();
    let golden = seal_golden(&fx, 16);
    let admitted = admit(&fx, &golden, 90, TTL);
    let ledger = LedgerCheckpoints {
        store: fx.store(),
        origin: Origin::Clone,
    };
    let ws = reserve_workspace_under(
        &fx.production,
        fx.owner_sid().0,
        admitted.slots.disk.generation,
        &ledger,
    )
    .unwrap();
    let far = Instant::now() + HELPER_BUDGET * 2;
    let prepared = ws
        .prepare_helper(admitted.slots.disk, &ledger, far, far, &|| false)
        .unwrap();
    let image = FileIdentity {
        volume: prepared.identity().volume,
        file: [0x51; 16],
    };
    let inputs = [
        (ArtifactRole::QemuImg, image),
        (ArtifactRole::Staging, prepared.identity()),
        (ArtifactRole::Golden, golden.evidence[0].identity),
    ];
    let settle = |output: Result<Vec<u8>, NativeRefusal>, disposition, proven: Option<&[_]>| {
        HelperSettlement {
            output,
            disposition,
            released: proven.map(|inputs: &[(ArtifactRole, FileIdentity)]| {
                held_release(&ws, prepared.slot(), prepared.identity(), inputs.to_vec())
            }),
        }
    };
    let writable = || {
        std::fs::OpenOptions::new()
            .write(true)
            .open(fx.slot_file(admitted.slots.disk))
            .is_ok()
    };
    let clean = StopDisposition::CleanRelease;
    match prepared.accept(
        settle(Ok(b"ok".to_vec()), clean, Some(&inputs)),
        &inputs,
        &|| false,
    ) {
        HelperOutcome::Accepted { output, proof } => {
            assert_eq!(output, b"ok");
            assert!(!writable(), "the accepted target stays writer-excluded");
            drop(proof);
            assert!(writable());
        }
        _ => panic!("matched clean release with output is accepted"),
    }
    for (name, settlement, cancelled) in [
        (
            "post-sample cancellation",
            settle(Ok(Vec::new()), clean, Some(&inputs)),
            true,
        ),
        (
            "helper error",
            settle(Err(NativeRefusal::JobUnverified), clean, Some(&inputs)),
            false,
        ),
        (
            "dirty release",
            settle(Ok(Vec::new()), StopDisposition::DirtyRelease, Some(&inputs)),
            false,
        ),
    ] {
        match prepared.accept(settlement, &inputs, &|| cancelled) {
            HelperOutcome::Refused { proof, .. } => {
                assert!(!writable(), "{name}: the refused output keeps its proof");
                drop(proof);
            }
            _ => panic!("{name}: output is refused with the proof kept"),
        }
    }
    assert_helper_uncertain_outcomes(&prepared, &inputs, image, &settle);
    assert_admission_closed();
}

fn assert_helper_uncertain_outcomes<'w>(
    prepared: &crate::vm::qualification::production::helper::PreparedHelper<'w, '_>,
    inputs: &[(ArtifactRole, FileIdentity); 3],
    image: FileIdentity,
    settle: &impl Fn(
        Result<Vec<u8>, NativeRefusal>,
        StopDisposition,
        Option<&[(ArtifactRole, FileIdentity)]>,
    ) -> HelperSettlement<'w>,
) {
    let clean = StopDisposition::CleanRelease;
    let other = [inputs[0], inputs[1]];
    let foreign = [inputs[0], (ArtifactRole::Staging, image), inputs[2]];
    for (name, settlement, expected) in [
        (
            "unproven release",
            settle(Ok(Vec::new()), StopDisposition::ChargedQuarantine, None),
            &inputs[..],
        ),
        (
            "other inputs",
            settle(Ok(Vec::new()), clean, Some(&other)),
            &inputs[..],
        ),
        (
            "expected inputs name another staging",
            settle(Ok(Vec::new()), clean, Some(inputs)),
            &foreign[..],
        ),
    ] {
        assert!(
            matches!(
                prepared.accept(settlement, expected, &|| false),
                HelperOutcome::Uncertain(_)
            ),
            "{name}: no matched release"
        );
    }
}

/// Standards 1 (I08/T23): a cancellation or the exclusive cutoff landing
/// during the final re-pin observation still refuses the output and keeps
/// the matched proof.
#[test]
fn a_cancellation_or_cutoff_during_the_final_repin_refuses_the_output() {
    for late in ["cancellation", "cutoff"] {
        let fx = SweepFixture::new();
        let golden = seal_golden(&fx, 18);
        let admitted = admit(&fx, &golden, 91, TTL);
        let ledger = LedgerCheckpoints {
            store: fx.store(),
            origin: Origin::Clone,
        };
        let ws = reserve_workspace_under(
            &fx.production,
            fx.owner_sid().0,
            admitted.slots.disk.generation,
            &ledger,
        )
        .unwrap();
        let far = Instant::now() + HELPER_BUDGET * 2;
        let cutoff = Instant::now() + Duration::from_secs(2);
        let prepared = ws
            .prepare_helper(admitted.slots.disk, &ledger, far, cutoff, &|| false)
            .unwrap();
        let inputs = [
            (
                ArtifactRole::QemuImg,
                FileIdentity {
                    volume: prepared.identity().volume,
                    file: [0x52; 16],
                },
            ),
            (ArtifactRole::Staging, prepared.identity()),
            (ArtifactRole::Golden, golden.evidence[0].identity),
        ];
        let settlement = HelperSettlement {
            output: Ok(b"ok".to_vec()),
            disposition: StopDisposition::CleanRelease,
            released: Some(held_release(
                &ws,
                prepared.slot(),
                prepared.identity(),
                inputs.to_vec(),
            )),
        };
        let cancelled = std::rc::Rc::new(Cell::new(false));
        let ran = std::rc::Rc::new(Cell::new(false));
        let (set, hooked, deadline) = (cancelled.clone(), ran.clone(), prepared.deadline());
        let cancellation = late == "cancellation";
        AFTER_REPIN.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                hooked.set(true);
                if cancellation {
                    set.set(true);
                } else {
                    std::thread::sleep(
                        deadline.saturating_duration_since(Instant::now())
                            + Duration::from_millis(20),
                    );
                }
            }));
        });
        let writable = || {
            std::fs::OpenOptions::new()
                .write(true)
                .open(fx.slot_file(admitted.slots.disk))
                .is_ok()
        };
        match prepared.accept(settlement, &inputs, &|| cancelled.get()) {
            HelperOutcome::Refused { proof, .. } => {
                assert!(ran.get(), "{late}: the re-pin observation ran");
                assert!(!writable(), "{late}: the refused output keeps its proof");
                drop(proof);
                assert!(writable());
            }
            _ => panic!("{late} during the re-pin must refuse the output"),
        }
        AFTER_REPIN.with(|hook| hook.borrow_mut().take());
        assert_admission_closed();
    }
}

/// Spec 1 (I05/I06, T25/T26): the worker stages only the sealed golden its
/// admission verified. Holding another sealed golden writes nothing.
#[tokio::test]
async fn a_worker_stages_only_its_admitted_sealed_golden() {
    let fx = SweepFixture::new();
    let admitted_golden = seal_golden(&fx, 41);
    let substitute = seal_golden(&fx, 42);
    assert_ne!(admitted_golden.template, substitute.template);
    let source = FakeSource::new(Instant::now());
    let run = Run::new(&fx, &source);
    let admitted = admit(&fx, &admitted_golden, 110, TTL);
    let (status, writes, seen) = Case::new(&fx, &substitute, Mode::Clean)
        .stage(&run, &admitted)
        .await;
    assert_eq!((status.unwrap(), writes), (Status::Interrupted, 0));
    assert!(
        !exists(&fx.gen_dir(admitted.slots.disk.generation)),
        "no clone write under another golden"
    );
    assert_eq!(seen.golden_lease_free, Some(true));
    assert!(sweep_until_retired(&fx, admitted.vm));
    assert_eq!(claims(&fx, admitted.vm), 0);
    assert_golden_intact(&fx, &admitted_golden);
    assert_golden_intact(&fx, &substitute);
    assert_admission_closed();
}

/// Spec 2 (I06, T11/T12): VARS are staged only with a consumed copy
/// authority naming the exact slot and content.
#[tokio::test]
async fn vars_need_a_consumed_authority_for_the_exact_content() {
    let fx = SweepFixture::new();
    let golden = seal_golden(&fx, 43);
    let source = FakeSource::new(Instant::now());
    let run = Run::new(&fx, &source);
    let admitted = admit(&fx, &golden, 111, TTL);
    let mut altered: ArtifactPin = golden.evidence[1].pin;
    altered.sha256[0] ^= 1;
    let mut case = Case::new(&fx, &golden, Mode::Clean);
    case.copy_content = Some(altered);
    let (status, ..) = case.stage(&run, &admitted).await;
    assert_eq!(status.unwrap(), Status::Interrupted);
    assert!(!exists(&fx.slot_file(admitted.slots.vars)), "no VARS slot");
    assert!(sweep_until_retired(&fx, admitted.vm));
    assert_eq!(claims(&fx, admitted.vm), 0);
    assert_admission_closed();
}

/// Standards 2 (I06/I24, T11/T26/T27): cancellation after the consumed copy
/// permit creates no VARS slot, and cancellation or the effect cutoff at
/// the publication decision prevents activation and keeps the claim.
#[tokio::test]
async fn cancellation_or_cutoff_after_the_last_check_prevents_the_effect() {
    for (index, point) in [
        "after the copy permit",
        "at publication",
        "cutoff at publication",
    ]
    .into_iter()
    .enumerate()
    {
        let fx = SweepFixture::new();
        let golden = seal_golden(&fx, 44);
        let source = FakeSource::new(Instant::now());
        let run = Run::new(&fx, &source);
        let admitted = admit(&fx, &golden, 112 + u16::try_from(index).unwrap(), TTL);
        let mut case = Case::new(&fx, &golden, Mode::Clean);
        let past_cutoff = || fx.clock.advance(0, 11);
        match point {
            "after the copy permit" => case.cancel_after_copy = true,
            "at publication" => case.cancel_at_settle = true,
            _ => {
                case.effect_cutoff = Some(Duration::from_secs(10));
                case.before_settle = &past_cutoff;
            }
        }
        let (status, ..) = case.stage(&run, &admitted).await;
        assert_eq!(status.unwrap(), Status::Interrupted, "{point}");
        if index == 0 {
            assert!(
                !exists(&fx.slot_file(admitted.slots.vars)),
                "{point}: no VARS slot"
            );
        }
        assert_eq!(
            count(
                &fx,
                "SELECT count(*) FROM vm_instances WHERE id=?1 AND state=1",
                admitted.vm
            ),
            0,
            "{point}: never activated"
        );
        if index == 1 {
            let cancelled: bool = fx
                .store()
                .transact(|db| {
                    Ok(db.query_row(
                        "SELECT failure_reason=?2 FROM vm_operations WHERE activity_id=?1",
                        rusqlite::params![
                            admitted.operation.receipt.activity_id,
                            FailureReason::Cancelled as i64
                        ],
                        |row| row.get(0),
                    )?)
                })
                .unwrap();
            assert!(cancelled, "{point}: the transaction saw the cancellation");
        }
        assert_eq!(claims(&fx, admitted.vm), 1, "{point}: claim retained");
        assert!(sweep_until_retired(&fx, admitted.vm), "{point}");
        assert_eq!(claims(&fx, admitted.vm), 0, "{point}");
        assert_golden_intact(&fx, &golden);
        assert_admission_closed();
    }
}
