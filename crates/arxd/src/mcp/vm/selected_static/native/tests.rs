use super::*;
use crate::store::vm::{self as store, backup_owner_fixture, static_vm};
use crate::vm::{Capacity, paths::ArtifactPin};
use std::cell::Cell;

const NOW: i64 = 1_800_000_000_000;
const HOST: HostObservation = HostObservation {
    owner_idle: Some(true),
    logical_cpus: Some(8),
    available_ram: Some(64 << 30),
    capacity: Some(Capacity {
        free_bytes: 250 << 30,
        managed_bytes: 0,
    }),
};

fn fixture() -> anyhow::Result<(tempfile::TempDir, Controller, Id, Origin)> {
    let (dir, db, target, generation) = backup_owner_fixture()?;
    let origin_generation = db.transact(|db| {
        db.execute(
            "UPDATE vm_static_instances SET state=1 WHERE id=?1",
            [target.vm],
        )?;
        static_vm::origin_generation(db, target.vm)
    })?;
    drop(db);
    let clock = ForegroundClock {
        utc: Some(Arc::new(std::sync::atomic::AtomicI64::new(NOW))),
    };
    let controller = VmController::open(dir.path(), VmPolicy::default(), clock)?;
    let origin = Origin {
        generation,
        source_generation: origin_generation,
        boot: [73; 16],
        port: 49152.try_into().unwrap(),
        ca_path: dir.path().join("origin-ca.der"),
        ca_receipt: ArtifactPin {
            size: 1,
            sha256: [7; 32],
        },
        retired: crate::vm::runtime::publication::Retirement::default(),
    };
    Ok((dir, controller, target.vm, origin))
}

fn admit(
    controller: &Controller,
    vm: Id,
    nonce: u8,
    operation: Operation<'_>,
) -> anyhow::Result<(PendingOperation, Id)> {
    let request = Request {
        principal: "alice",
        vm,
        request_id: RequestId {
            key: [nonce; 16],
            issued_at_ms: NOW,
        },
        operation,
        disk: DiskClaim::default(),
    };
    let Admission::Admitted(worker) = controller.admit(&request, HOST, TEST_RESOURCES)? else {
        panic!("expected fresh admission");
    };
    let receipt = controller.foreground_operation_ref("alice", worker.activity_id())?;
    Ok((worker, receipt))
}

fn state(controller: &Controller, vm: Id) -> anyhow::Result<Option<StaticState>> {
    controller
        .native_store()
        .read_only(|db| static_vm::owned_state(db, "alice", vm))
}

fn media(controller: &Controller, generation: Id) -> anyhow::Result<Vec<String>> {
    controller.native_store().read_only(|db| {
        let mut rows = db.prepare(
            "SELECT role||hex(object_key)||state||hex(volume_id)||hex(directory_id)||
                    hex(file_id)||hex(content_digest)||bytes
             FROM vm_artifacts WHERE generation_id=?1 ORDER BY role",
        )?;
        Ok(rows
            .query_map([generation], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    })
}

#[test]
fn web_start_does_not_enroll_compose_and_refuses_retired_origin_or_route() -> anyhow::Result<()> {
    let (_dir, controller, vm, origin) = fixture()?;
    let (start, receipt) = admit(&controller, vm, 1, Operation::Start)?;
    let db = controller.native_store();
    let retired = Origin {
        retired: crate::vm::runtime::publication::Retirement::default(),
        ..origin.clone()
    };
    retired.retired.retire();
    assert!(
        controller
            .finish_static_web_start(&start, vm, &retired, || true)
            .is_err()
    );
    let checks = Cell::new(true);
    assert!(
        controller
            .finish_static_web_start(&start, vm, &origin, || checks.replace(false))
            .is_err()
    );
    assert_eq!(state(&controller, vm)?, Some(StaticState::Stopped));
    assert_eq!(
        controller
            .operation_status("alice", receipt)?
            .unwrap()
            .state,
        Status::Pending
    );

    let compose_boot_count = || {
        db.read_only(|db| {
            store::count(
                db,
                "SELECT count(*) FROM vm_compose_boots WHERE vm=?1",
                [vm],
            )
        })
    };
    let before = compose_boot_count()?;
    controller.finish_static_web_start(&start, vm, &origin, || true)?;
    assert_eq!(state(&controller, vm)?, Some(StaticState::Running));
    assert_eq!(
        controller
            .operation_status("alice", receipt)?
            .unwrap()
            .state,
        Status::Succeeded
    );
    assert_eq!(compose_boot_count()?, before);
    assert_eq!(
        db.read_only(|db| {
            store::count(
                db,
                "SELECT count(*) FROM vm_compose_boots WHERE vm=?1 AND retired=0",
                [vm],
            )
        })?,
        0
    );
    Ok(())
}

#[test]
fn stop_outcomes_and_lost_run_preserve_committed_media() -> anyhow::Result<()> {
    for (request, disposition, expected, status) in [
        (
            true,
            StopDisposition::CleanRelease,
            StaticState::Stopped,
            Status::Succeeded,
        ),
        (
            true,
            StopDisposition::DirtyRelease,
            StaticState::Recovering,
            Status::Failed,
        ),
        (
            true,
            StopDisposition::ChargedQuarantine,
            StaticState::Recovering,
            Status::Interrupted,
        ),
        (
            false,
            StopDisposition::CleanRelease,
            StaticState::Recovering,
            Status::Interrupted,
        ),
    ] {
        let (_dir, controller, vm, origin) = fixture()?;
        let (start, _) = admit(&controller, vm, 1, Operation::Start)?;
        controller.finish_static_web_start(&start, vm, &origin, || true)?;
        let before = media(&controller, origin.generation)?;
        assert_eq!(before.len(), 2);

        let stop = if request {
            Some(admit(&controller, vm, 2, Operation::Stop)?)
        } else {
            None
        };
        settle_static_stop(
            &controller,
            vm,
            stop.as_ref().map(|(worker, _)| worker),
            disposition,
        )?;
        assert_eq!(state(&controller, vm)?, Some(expected));
        if let Some((_, receipt)) = stop {
            assert_eq!(
                controller
                    .operation_status("alice", receipt)?
                    .unwrap()
                    .state,
                status
            );
        }
        let db = controller.native_store();
        let claims = db.read_only(|db| static_vm::recovery_claims(db))?;
        if expected == StaticState::Recovering {
            assert_eq!(claims.len(), 1);
            assert_eq!(
                (claims[0].vm, claims[0].generation),
                (vm, origin.generation)
            );
        } else {
            assert!(claims.is_empty());
        }
        assert_eq!(media(&controller, origin.generation)?, before);
        assert_eq!(
            db.read_only(|db| {
                store::count(
                    db,
                    "SELECT count(*) FROM vm_compose_volumes WHERE vm=?1",
                    [vm],
                )
            })?,
            1
        );
    }
    Ok(())
}

/// Review finding (PR 5, round 2): an explicit stop queued or running when
/// the worker's drain fences, whose guest then releases dirtily, is drain
/// evidence. Its own receipt settles and records the dirty release, and
/// recovery may later confirm custody, yet the drain reports a forced
/// teardown rather than a clean one. A run that settled before the fence is
/// that stop's own evidence.
#[test]
fn a_dirty_stop_settling_during_the_drain_is_forced_whoever_asked_for_it() -> anyhow::Result<()> {
    for (explicit, fenced, disposition, forced) in [
        (true, true, StopDisposition::DirtyRelease, true),
        (true, true, StopDisposition::ChargedQuarantine, true),
        (true, true, StopDisposition::CleanRelease, false),
        (false, true, StopDisposition::DirtyRelease, true),
        (true, false, StopDisposition::DirtyRelease, false),
    ] {
        let case = format!("explicit={explicit} fenced={fenced} {disposition:?}");
        let (_dir, controller, vm, origin) = fixture()?;
        let host = crate::service::application::tests::private_temp();
        let supervisor = Supervisor::new(
            host.path(),
            VmPolicy::default(),
            ForegroundClock { utc: None },
            None,
            NativeRefusal::Disabled,
            None,
        )?;
        let (start, _) = admit(&controller, vm, 1, Operation::Start)?;
        controller.finish_static_web_start(&start, vm, &origin, || true)?;
        let stop = if explicit {
            Some(admit(&controller, vm, 2, Operation::Stop)?)
        } else {
            None
        };
        if fenced {
            supervisor.fence();
        }
        let release = supervisor.track_release();
        release.launched();
        settle_run(
            &release,
            &controller,
            vm,
            stop.as_ref().map(|(worker, _)| worker),
            disposition,
        )?;
        if let Some((_, receipt)) = stop {
            // The explicit stop's own receipt settles either way.
            let settled = controller.operation_status("alice", receipt)?.unwrap();
            assert_ne!(settled.state, Status::Pending, "{case}");
        }
        drop(release);
        assert_eq!(supervisor.forced_release(), forced, "{case}");
    }
    Ok(())
}

#[test]
fn failed_static_start_release_stays_forced_after_recovery_of_the_same_media() -> anyhow::Result<()>
{
    for disposition in [
        StopDisposition::DirtyRelease,
        StopDisposition::ChargedQuarantine,
    ] {
        let (_dir, controller, vm, origin) = fixture()?;
        let host = crate::service::application::tests::private_temp();
        let supervisor = Supervisor::new(
            host.path(),
            VmPolicy::default(),
            ForegroundClock { utc: None },
            None,
            NativeRefusal::Disabled,
            None,
        )?;
        let (start, _) = admit(&controller, vm, 1, Operation::Start)?;
        let release = supervisor.track_release();
        release.launched();
        // Model either prelaunch or origin provisioning failing after the
        // guest launched. The machine records the checked stop before the
        // owner settles its failed start. A drain may arrive in between.
        release.checked(disposition);
        supervisor.fence();
        controller.finish(&start, Completion::CleanupUnconfirmed)?;
        drop(release);
        assert_eq!(state(&controller, vm)?, Some(StaticState::Recovering));
        let before = media(&controller, origin.generation)?;
        controller.native_store().transact(|db| {
            let [claim] = static_vm::recovery_claims(db)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("expected one recovery claim"))?;
            assert!(static_vm::settle_recovery(db, claim, true, NOW)?);
            Ok(())
        })?;
        assert_eq!(state(&controller, vm)?, Some(StaticState::Stopped));
        assert_eq!(media(&controller, origin.generation)?, before);
        assert!(supervisor.forced_release());
    }
    Ok(())
}
