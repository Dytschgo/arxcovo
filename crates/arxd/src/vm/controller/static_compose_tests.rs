use super::super::{
    reaper::{self, ClosedCustody},
    runtime::ReaperRuntime,
    static_web::StaticState,
};
use super::*;

#[test]
fn static_runtime_reaper_retries_failed_settlement_without_losing_claim() -> Result<()> {
    use super::super::runtime::{Quiesced, StopDisposition};
    use store::static_vm;

    struct TestClock;

    impl Clock for TestClock {
        fn now(&self) -> ClockReading {
            ClockReading {
                utc_ms: 1_800_000_000_000,
                monotonic: Instant::now(),
            }
        }
    }

    struct Released(Id, Id);

    impl ReaperRuntime for Released {
        fn quiesce(&self, _: &reaper::CleanupWork, _: Instant) -> Quiesced {
            panic!("static recovery must not quiesce disposal work")
        }
        fn graceful_stop(&self, _: &reaper::CleanupWork, _: Instant) -> StopDisposition {
            panic!("static recovery must not stop by stale process identity")
        }
        fn force_reap(&self, _: &reaper::CleanupWork, _: Instant) -> StopDisposition {
            panic!("static recovery must not force reap")
        }
        fn static_released(&self, vm: Id, generation: Id, deadline: Instant) -> bool {
            assert_eq!((vm, generation), (self.0, self.1));
            Instant::now() < deadline
        }
    }

    let (dir, db, target, generation) = store::backup_owner_fixture()?;
    drop(db);
    let controller = VmController::open(dir.path(), VmPolicy::default(), TestClock)?;
    let db = controller.compose_store();
    let claims = || db.read_only(|db| static_vm::recovery_claims(db));
    let before = claims()?;
    assert_eq!(before.len(), 1);
    assert_eq!(
        (before[0].vm, before[0].generation),
        (target.vm, generation)
    );
    db.transact(|db| {
        db.execute_batch(
            "CREATE TEMP TRIGGER fixture_reject_static_recovery
                 BEFORE UPDATE OF state ON vm_static_instances WHEN OLD.state=3 AND NEW.state=1
                 BEGIN SELECT RAISE(ABORT,'fixture settlement error'); END;",
        )?;
        Ok(())
    })?;

    let released = Released(target.vm, generation);
    assert!(controller.sweep_with(&released, &ClosedCustody)?);
    assert_eq!(claims()?, before);
    db.transact(|db| {
        assert_eq!(
            static_vm::owned_state(db, "alice", target.vm)?,
            Some(StaticState::Recovering)
        );
        assert_eq!(
            db.query_row(
                "SELECT cleanup_confirmed FROM activity WHERE id=?1",
                [before[0].activity_id],
                |row| row.get::<_, Option<bool>>(0)
            )?,
            Some(false)
        );
        db.execute_batch("DROP TRIGGER fixture_reject_static_recovery;")?;
        Ok(())
    })?;
    assert!(controller.sweep_with(&released, &ClosedCustody)?);
    assert!(claims()?.is_empty());
    db.read_only(|db| {
        let (slots, _) = static_vm::active_pair(db, "alice", target.vm)?.unwrap();
        assert_eq!(slots.disk.generation, generation);
        Ok(())
    })
}

#[test]
fn static_compose_template_is_ineligible_for_test_clone() -> Result<()> {
    let (_dir, store, _, _) = store::backup_owner_fixture()?;
    let template = [5u8; 16];
    let digest = [6u8; 32];
    let now = 1_800_000_000_000;
    let request = Request {
        principal: "alice",
        vm: [7; 16],
        request_id: super::super::RequestId::parse(&format!("{now:016x}{:016x}", 1)).unwrap(),
        operation: Operation::Clone {
            template,
            lease_seconds: None,
        },
        disk: DiskClaim {
            images: 4096,
            ..Default::default()
        },
    };
    store.transact(|db| {
        db.execute("INSERT INTO vm_templates VALUES(?1,1,?2,?2,?2,4096)", params![template, digest])?;
        db.execute(
            "INSERT INTO vm_build_intents(id,recipe_id,recipe_digest,staging_bytes,template_id,health_verified,state)
                 VALUES(?1,?2,?3,0,?4,1,'sealed')",
            params![[4u8; 16], hex::encode(crate::vm::qualification_record::DockerRecipe::identity(digest).recipe_id), digest, template],
        )?;
        assert!(matches!(target(db, &request, now)?, Err(Refusal::NotFound)));
        db.execute("UPDATE vm_build_intents SET recipe_id=?1 WHERE template_id=?2",
            params![hex::encode(&digest[..16]), template])?;
        assert!(matches!(target(db, &request, now)?, Ok(Target::Clone { .. })));
        Ok(())
    })
}
