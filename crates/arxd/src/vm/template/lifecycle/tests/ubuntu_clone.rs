//! Offline LH-04 journey. The seed and ledger are real. Installer and guest
//! observations and the linked disk format are fixtures.

use super::*;
use crate::{
    store::vm as store,
    vm::{
        Action, ExpiryClaim, Guest,
        reaper::{CleanupKind, CleanupWork, fixture::FixtureCustody},
        runtime::{self, Quiesced, ReaperRuntime},
        template::{ubuntu, ubuntu_web::cidata_files},
    },
};
use rusqlite::params;
use std::{
    cell::Cell,
    sync::{Arc, Mutex},
};

mod boot_ledger;

const PRINCIPAL: &str = "fixture";
const GOLDEN_DISK: &[u8] = b"synthetic installed Ubuntu TEST disk";
const GOLDEN_VARS: &[u8] = b"synthetic firmware vars";
const CLONE: DiskClaim = DiskClaim {
    images: (size_of::<Id>() + GOLDEN_VARS.len()) as u64,
    metadata: MIB,
    staging: MIB,
};
const BUILD_CHARGE: u64 = 2 * MIB;
const STATE_RESERVE: u64 = 9 * MIB;
const LEASE_SECONDS: u64 = 60;
const CLONE_HEADROOM: u64 =
    STATE_RESERVE + BUILD_CHARGE + CLONE.images + CLONE.metadata + CLONE.staging;

#[derive(Clone)]
struct JourneyClock(Arc<Mutex<ClockReading>>);

impl Clock for JourneyClock {
    fn now(&self) -> ClockReading {
        *self.0.lock().unwrap()
    }
}

impl JourneyClock {
    fn advance(&self, seconds: u64) {
        let elapsed = Duration::from_secs(seconds);
        let mut reading = self.0.lock().unwrap();
        reading.utc_ms += i64::try_from(elapsed.as_millis()).unwrap();
        reading.monotonic += elapsed;
    }
}

struct UbuntuJourney {
    ctl: VmController<JourneyClock>,
    clock: JourneyClock,
    root: tempfile::TempDir,
}

impl UbuntuJourney {
    fn new() -> Self {
        let root = private_temp();
        protect_fixture(root.path(), true);
        let clock = JourneyClock(Arc::new(Mutex::new(ClockReading {
            utc_ms: NOW,
            monotonic: Instant::now(),
        })));
        let ctl = VmController::open(root.path(), VmPolicy::default(), clock.clone()).unwrap();
        Self { ctl, clock, root }
    }

    fn reopen(self) -> Self {
        let Self { ctl, clock, root } = self;
        drop(ctl);
        let ctl = VmController::open(root.path(), VmPolicy::default(), clock.clone()).unwrap();
        Self { ctl, clock, root }
    }

    fn lifecycle(&self, available: u64) -> Lifecycle<'_, JourneyClock> {
        let policy = VmPolicy::default();
        let capacity = runtime::capacity(
            0,
            available,
            policy.free_floor + available,
            available,
            policy.disk_cap,
            policy.free_floor,
        )
        .unwrap();
        Lifecycle {
            controller: &self.ctl,
            host: HostObservation {
                owner_idle: Some(true),
                logical_cpus: Some(8),
                available_ram: Some(32 * GIB),
                capacity: Some(capacity),
            },
            resources: Resources {
                vcpus: 2,
                guest_ram: 4 * GIB,
                overhead_ram: 256 * MIB,
            },
        }
    }

    fn build(&self) -> (Id, [u8; 32]) {
        let (recipe, guest) = ubuntu::test_recipe_fixture();
        let digest = recipe.test_recipe_digest().unwrap();
        let catalog = hex::encode(&digest[..16]);
        let mut rt = self.runtime();
        let request = BuildRequest {
            recipe: &catalog,
            digest,
            ..spec()
        };
        let peak = request.retained.total().unwrap() + request.transient.total().unwrap();
        let BuildResult::Created(golden, operation) = self
            .lifecycle(STATE_RESERVE + peak)
            .build(Installer::Fixture(&mut rt), request, |id| {
                recipe.render_test_seed(id, guest).map(Seed::Ubuntu)
            })
            .unwrap()
        else {
            panic!("expected fresh Ubuntu TEST golden");
        };
        assert_eq!(operation.receipt.status, Status::Succeeded);
        assert_eq!(rt.detached_steps.last(), Some(&"stop"));
        let slots = rt.build.unwrap();
        for slot in [slots.seed, slots.verification.disk, slots.verification.vars] {
            assert!(!rt.path(slot).exists());
        }
        assert_eq!(self.scalar("SELECT staging_bytes FROM vm_build_intents"), 0);
        assert_eq!(
            self.scalar("SELECT guest FROM vm_templates"),
            Guest::UbuntuX86_64 as i64
        );
        assert_eq!(
            self.scalar("SELECT bytes FROM vm_templates"),
            i64::try_from(BUILD_CHARGE).unwrap()
        );
        (golden.id, digest)
    }

    fn golden(&self, rt: &mut UbuntuRuntime<'_>, digest: [u8; 32]) -> Golden {
        let conn = db(self.root.path());
        let (id, slots) = store::sealed_pair(&conn, &hex::encode(&digest[..16]), digest)
            .unwrap()
            .expect("sealed Ubuntu TEST recipe");
        let files = rt.capture_golden(slots, MIB).unwrap();
        for (slot, evidence) in [(slots.disk, files.disk), (slots.vars, files.vars)] {
            assert!(store::evidence_matches(&conn, slot, evidence, "sealed").unwrap());
        }
        Golden { id, slots, files }
    }

    fn runtime(&self) -> UbuntuRuntime<'_> {
        UbuntuRuntime {
            root: self.root.path(),
            custody: FixtureCustody::open(self.root.path()).unwrap(),
            build: None,
            clone: None,
            boot: None,
            detached_steps: Vec::new(),
        }
    }

    fn sweep_clone(&self, vm: Id, custody: &FixtureCustody) -> CleanupKind {
        let runtime = ReleasedClone {
            vm,
            visited: Cell::new(None),
        };
        assert!(self.ctl.sweep_with(&runtime, custody).unwrap());
        runtime
            .visited
            .get()
            .expect("sweep must visit the clone claim")
    }

    fn sweep_staging(&self, vm: Id, custody: &FixtureCustody, expected: (Status, bool)) -> i64 {
        let CleanupKind::Staging {
            vm: claimed,
            activity_id,
        } = self.sweep_clone(vm, custody)
        else {
            panic!("expected the unpublished clone's staging claim");
        };
        assert_eq!(claimed, vm);
        let receipt = db(self.root.path())
            .query_row(
                "SELECT status,cleanup_confirmed FROM activity
                 WHERE id=?1 AND vm=?2 AND principal='arxd' AND vm_owner=?3 AND action=?4",
                params![activity_id, vm, PRINCIPAL, Action::Recover as i64],
                |row| {
                    Ok((
                        Status::from_code(row.get(0)?)?,
                        row.get::<_, Option<bool>>(1)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(receipt, (expected.0, Some(expected.1)));
        activity_id
    }

    fn scalar(&self, query: &str) -> i64 {
        scalar(self.root.path(), query)
    }

    fn claim(&self) -> (u64, u64) {
        db(self.root.path())
            .query_row(
                "SELECT persistent, staging FROM vm_disk_claims",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    }
}

struct UbuntuRuntime<'a> {
    root: &'a Path,
    custody: FixtureCustody,
    build: Option<BuildSlots>,
    clone: Option<(Id, PairSlots)>,
    boot: Option<Boot>,
    detached_steps: Vec<&'static str>,
}

impl UbuntuRuntime<'_> {
    fn path(&self, slot: ArtifactSlot) -> PathBuf {
        self.custody.path(slot.role, slot.key)
    }

    fn read(&self, slot: ArtifactSlot, limit: u64) -> Result<(ArtifactEvidence, Vec<u8>), Failure> {
        self.custody.read(slot, limit).map_err(Failure::Store)
    }

    fn stage_file(&self, slot: ArtifactSlot, bytes: &[u8]) -> Result<(), Failure> {
        self.custody.stage(slot, bytes).map_err(Failure::Store)?;
        Ok(())
    }

    fn assert_golden(&self, golden: &Golden) {
        let (disk, disk_bytes) = self.read(golden.slots.disk, MIB).unwrap();
        let (vars, vars_bytes) = self.read(golden.slots.vars, MIB).unwrap();
        assert_eq!((disk, vars), (golden.files.disk, golden.files.vars));
        assert_eq!(disk_bytes, GOLDEN_DISK);
        assert_eq!(vars_bytes, GOLDEN_VARS);
    }
}

impl TemplateRuntime for UbuntuRuntime<'_> {
    fn stage(
        &mut self,
        slots: BuildSlots,
        request: &BuildRequest<'_>,
        seed: &[u8],
    ) -> Result<ArtifactEvidence, Failure> {
        let peak = request.retained.total().unwrap() + request.transient.total().unwrap();
        assert_eq!(
            scalar(
                self.root,
                "SELECT staging_bytes FROM vm_build_intents WHERE state='pending'"
            ),
            i64::try_from(peak).unwrap()
        );
        let files = cidata_files(seed).unwrap();
        assert_eq!(files[5], ubuntu::nocloud_meta(slots.id).as_bytes());
        assert!(
            std::str::from_utf8(files[6])
                .unwrap()
                .contains("/target/etc/netplan/60-arxcovo-test.yaml")
        );
        self.build = Some(slots);
        self.stage_file(slots.seed, seed)?;
        self.stage_file(slots.pair.disk, b"fixture disk before install")?;
        self.stage_file(slots.pair.vars, GOLDEN_VARS)?;
        Ok(self.read(slots.seed, request.transient.staging)?.0)
    }

    fn install(
        &mut self,
        slots: BuildSlots,
        timeout: Duration,
    ) -> Result<(Boot, StopDisposition), Failure> {
        assert_eq!(self.build, Some(slots));
        assert!(self.path(slots.seed).is_file());
        let phase = InstallerPhase::UbuntuInstall;
        let stage = InstallerBudget::start(phase.recipe())
            .stage(phase, timeout)
            .unwrap();
        fs::write(self.path(slots.pair.disk), GOLDEN_DISK)
            .map_err(|err| Failure::Store(err.into()))?;
        let observed_at = tokio::time::Instant::now();
        let release = StopDisposition::CleanRelease;
        stage
            .complete(Ok(()), release, false)
            .map_err(|report| Failure::Installer {
                report,
                observed_at,
            })?;
        Ok((INSTALL, release))
    }

    fn capture_golden(&mut self, slots: PairSlots, images: u64) -> Result<Pair, Failure> {
        assert!(self.boot.is_none());
        let (disk, _) = self.read(slots.disk, images)?;
        let (vars, _) = self.read(slots.vars, images - disk.pin.size)?;
        Ok(Pair { disk, vars })
    }

    fn link(&mut self, golden: &Golden, slot: LinkedSlot, images: u64) -> Result<Linked, Failure> {
        assert!(self.boot.is_none());
        let slots = match slot {
            LinkedSlot::Verification(slots) => slots,
            LinkedSlot::Clone(vm, slots) => {
                let (persistent, staging, active): (u64, u64, bool) = db(self.root)
                    .query_row(
                        "SELECT c.persistent, c.staging, g.active FROM vm_disk_claims c
                         JOIN vm_generations g ON g.vm_id=c.vm WHERE c.vm=?1 AND g.id=?2",
                        params![vm, slots.disk.generation],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .unwrap();
                assert_eq!(
                    (persistent, staging, active),
                    (images + CLONE.metadata, CLONE.staging, false)
                );
                self.clone = Some((vm, slots));
                slots
            }
        };
        // The synthetic overlay records the exact backing slot as its entire
        // payload. The golden is only opened for reads during linking.
        let overlay = golden.slots.disk.key;
        let (source_vars, vars) = self.read(golden.slots.vars, golden.files.vars.pin.size)?;
        let (backing, _) = self.read(golden.slots.disk, golden.files.disk.pin.size)?;
        if source_vars != golden.files.vars || backing != golden.files.disk {
            return Err(Failure::ChangedPair);
        }
        if overlay.len() as u64 + vars.len() as u64 > images {
            return Err(Failure::Media);
        }
        self.stage_file(slots.disk, &overlay)?;
        self.stage_file(slots.vars, &vars)?;
        let files = self.capture_golden(slots, images)?;
        Ok(Linked {
            slot,
            files,
            backing,
        })
    }

    fn boot_detached(&mut self, pair: &Linked) -> Result<Boot, Failure> {
        let slots = self.build.unwrap();
        assert_eq!(pair.slot, LinkedSlot::Verification(slots.verification));
        assert!(self.boot.replace(DETACHED).is_none());
        self.detached_steps.push("boot");
        fs::write(
            self.path(slots.verification.vars),
            b"detached guest wrote vars",
        )
        .map_err(|err| Failure::Store(err.into()))?;
        Ok(DETACHED)
    }

    fn ready(&mut self, boot: Boot) -> Result<Readiness, Failure> {
        assert_eq!(self.boot, Some(boot));
        self.detached_steps.push("ready");
        Ok(Readiness::ScriptChannel)
    }

    fn health(
        &mut self,
        boot: Boot,
        script: &str,
        seconds: u32,
    ) -> Result<(ScriptStatus, Option<u32>), Failure> {
        assert_eq!(self.boot, Some(boot));
        assert_eq!((script, seconds), (DETACHED_HEALTH, 30));
        self.detached_steps.push("health");
        Ok((ScriptStatus::Exited, Some(0)))
    }

    fn stop(&mut self, boot: Boot) -> StopDisposition {
        assert_eq!(self.detached_steps, ["boot", "ready", "health"]);
        assert_eq!(self.boot.take(), Some(boot));
        self.detached_steps.push("stop");
        StopDisposition::CleanRelease
    }

    fn discard_transients(&mut self, slots: BuildSlots) -> Result<(), Failure> {
        assert!(self.boot.is_none());
        assert_eq!(self.build, Some(slots));
        for slot in [slots.seed, slots.verification.disk, slots.verification.vars] {
            fs::remove_file(self.path(slot)).map_err(|err| Failure::Store(err.into()))?;
        }
        Ok(())
    }
}

/// This stopped fixture owns a single clone and never starts a clone child.
struct ReleasedClone {
    vm: Id,
    visited: Cell<Option<CleanupKind>>,
}

impl ReaperRuntime for ReleasedClone {
    fn quiesce(&self, work: &CleanupWork, _: Instant) -> Quiesced {
        assert_eq!(work.kind.vm(), Some(self.vm));
        assert!(self.visited.replace(Some(work.kind)).is_none());
        assert!(matches!(
            work.kind,
            CleanupKind::Expiry { .. } | CleanupKind::Staging { .. }
        ));
        Quiesced::Offline
    }

    fn graceful_stop(&self, _: &CleanupWork, _: Instant) -> StopDisposition {
        panic!("offline clone must not be stopped")
    }

    fn force_reap(&self, _: &CleanupWork, _: Instant) -> StopDisposition {
        panic!("offline clone must not be reaped")
    }
}

fn pinned_clone_request(golden: &Golden, nonce: u64) -> Request<'static> {
    Request {
        principal: PRINCIPAL,
        request_id: key(nonce),
        vm: [0; 16],
        operation: Operation::Clone {
            template: golden.id,
            lease_seconds: Some(LEASE_SECONDS),
        },
        disk: CLONE,
    }
}

#[test]
fn pinned_ubuntu_test_reopens_and_links_at_the_bound_then_disposes_only_the_clone() {
    let journey = UbuntuJourney::new();
    let (template, digest) = journey.build();
    let journey = journey.reopen();
    let mut rt = journey.runtime();
    let golden = journey.golden(&mut rt, digest);
    assert_eq!(golden.id, template);
    assert!(
        rt.read(golden.slots.disk, golden.files.disk.pin.size - 1)
            .is_err()
    );
    rt.assert_golden(&golden);
    assert!(matches!(
        journey.lifecycle(CLONE_HEADROOM - 1).linked_clone(
            &mut rt,
            &golden,
            pinned_clone_request(&golden, 1)
        ),
        Err(Failure::Refused(Refusal::Disk))
    ));
    assert!(rt.clone.is_none());
    assert_eq!(journey.scalar("SELECT count(*) FROM vm_disk_claims"), 0);

    let CloneResult::Created(linked, operation) = journey
        .lifecycle(CLONE_HEADROOM)
        .linked_clone(&mut rt, &golden, pinned_clone_request(&golden, 1))
        .unwrap()
    else {
        panic!("expected fresh Ubuntu TEST clone");
    };
    let (vm, slots) = rt.clone.unwrap();
    assert_eq!(linked.slot, LinkedSlot::Clone(vm, slots));
    assert_eq!(linked.backing, golden.files.disk);
    assert_eq!(
        rt.read(slots.disk, CLONE.images).unwrap().1,
        golden.slots.disk.key
    );
    assert_eq!(rt.read(slots.vars, CLONE.images).unwrap().1, GOLDEN_VARS);
    assert_eq!(journey.claim(), (CLONE.persistent().unwrap(), 0));
    let status = journey.ctl.get_status(PRINCIPAL, vm).unwrap().unwrap();
    assert_eq!(status.state, "stopped");
    assert!(!status.ready);
    assert!(matches!(
        journey.lifecycle(CLONE_HEADROOM).linked_clone(&mut rt, &golden, pinned_clone_request(&golden, 1)),
        Ok(CloneResult::Existing(prior)) if prior == operation
    ));

    fs::write(rt.path(slots.disk), b"clone write").unwrap();
    fs::write(rt.path(slots.vars), b"clone-local vars").unwrap();
    rt.assert_golden(&golden);

    // A different file at the clone path must survive the sweep, and the
    // generation remains charged until the exact clone pair is recoverable.
    let displaced = journey.root.path().join("displaced-clone");
    fs::rename(rt.path(slots.disk), &displaced).unwrap();
    fs::write(rt.path(slots.disk), b"unattributed file").unwrap();
    journey.clock.advance(LEASE_SECONDS);
    let visited = journey.sweep_clone(vm, &rt.custody);
    assert_eq!(journey.claim(), (CLONE.persistent().unwrap(), 0));
    assert_eq!(
        rt.read(slots.disk, CLONE.images).unwrap().1,
        b"unattributed file"
    );
    assert_eq!(
        rt.read(slots.vars, CLONE.images).unwrap().1,
        b"clone-local vars"
    );
    let [claim]: [ExpiryClaim; 1] = journey.ctl.expiry_intents().unwrap().try_into().unwrap();
    assert_eq!(claim.vm, vm);
    let expected_claim = CleanupKind::Expiry {
        vm,
        activity_id: claim.activity_id,
    };
    assert_eq!(visited, expected_claim);
    assert_eq!(
        journey.scalar("SELECT cleanup_confirmed FROM activity WHERE action=7"),
        0
    );

    fs::remove_file(rt.path(slots.disk)).unwrap();
    fs::rename(displaced, rt.path(slots.disk)).unwrap();
    journey.clock.advance(5);
    assert_eq!(journey.sweep_clone(vm, &rt.custody), expected_claim);
    assert_eq!(journey.scalar("SELECT count(*) FROM vm_disk_claims"), 0);
    assert!(journey.ctl.expiry_intents().unwrap().is_empty());
    assert_eq!(
        store::tombstone_proof(&db(journey.root.path()), PRINCIPAL, vm).unwrap(),
        Some((claim.activity_id, Some(true)))
    );
    assert!(!rt.path(slots.disk).exists());
    assert!(!rt.path(slots.vars).exists());
    assert_eq!(
        journey.scalar("SELECT count(*) FROM vm_generations WHERE active=1"),
        1
    );
    assert_eq!(journey.scalar("SELECT count(*) FROM vm_templates"), 1);
    rt.assert_golden(&golden);
}

#[test]
fn pinned_ubuntu_test_partial_clone_keeps_its_claim_until_proven_cleanup() {
    let journey = UbuntuJourney::new();
    let (_, digest) = journey.build();
    let mut rt = journey.runtime();
    let golden = journey.golden(&mut rt, digest);
    let lifecycle = journey.lifecycle(CLONE_HEADROOM);
    let CloneAdmission::Fresh(vm, slots, worker, operation) = journey
        .ctl
        .admit_linked_clone(
            pinned_clone_request(&golden, 1),
            lifecycle.host,
            lifecycle.resources,
            golden.slots,
            golden.files.evidence(),
        )
        .unwrap()
        .unwrap()
    else {
        panic!("expected a fresh clone claim");
    };
    let linked = rt
        .link(&golden, LinkedSlot::Clone(vm, slots), CLONE.images)
        .unwrap();
    // Simulate a staging failure after both files had been created. The
    // worker rolls back VARS and retains its identity for a later handoff.
    fs::remove_file(rt.path(slots.vars)).unwrap();
    assert_eq!(
        journey
            .ctl
            .finish_linked_clone_with(&worker, slots, Err(Some(FailureReason::CloneFailed)))
            .unwrap(),
        Status::Interrupted
    );

    let activity_id = journey.sweep_staging(vm, &rt.custody, (Status::Pending, false));
    assert_eq!(
        rt.read(slots.disk, CLONE.images).unwrap().0,
        linked.files.disk
    );
    assert!(!rt.path(slots.vars).exists());
    assert_eq!(
        journey.claim(),
        (CLONE.persistent().unwrap(), CLONE.staging)
    );

    // The original worker can hand off identities without publishing the
    // interrupted clone or erasing the failure recorded on its receipt.
    assert_eq!(
        journey
            .ctl
            .finish_linked_clone(&worker, slots, Some(linked.files.evidence()))
            .unwrap(),
        Status::Interrupted
    );
    assert_eq!(
        journey.claim(),
        (CLONE.persistent().unwrap(), CLONE.staging)
    );
    drop(rt);

    let journey = journey.reopen();
    let mut rt = journey.runtime();
    let golden = journey.golden(&mut rt, digest);
    let receipt = journey
        .ctl
        .operation_status(PRINCIPAL, operation.id)
        .unwrap()
        .unwrap();
    assert_eq!(receipt.vm, Some(vm));
    assert_eq!(receipt.failure, Some(FailureReason::CloneFailed));
    assert!(matches!(
        journey.lifecycle(CLONE_HEADROOM).linked_clone(
            &mut rt, &golden, pinned_clone_request(&golden, 1)
        ),
        Ok(CloneResult::Existing(prior))
            if prior.id == operation.id && prior.receipt.status == Status::Interrupted
    ));
    assert!(matches!(
        journey.lifecycle(CLONE_HEADROOM).linked_clone(
            &mut rt,
            &golden,
            pinned_clone_request(&golden, 3)
        ),
        Err(Failure::Refused(Refusal::Shutdown))
    ));
    assert!(rt.clone.is_none());
    assert_eq!(
        journey.claim(),
        (CLONE.persistent().unwrap(), CLONE.staging)
    );

    assert_eq!(
        journey.sweep_staging(vm, &rt.custody, (Status::Succeeded, true)),
        activity_id
    );
    assert_eq!(journey.scalar("SELECT count(*) FROM vm_disk_claims"), 0);
    assert_eq!(journey.scalar("SELECT count(*) FROM vm_instances"), 0);
    assert!(!rt.path(slots.disk).exists());
    assert!(!rt.path(slots.vars).exists());
    assert_eq!(
        journey.scalar("SELECT count(*) FROM vm_generations WHERE active=1"),
        1
    );
    rt.assert_golden(&golden);
}
