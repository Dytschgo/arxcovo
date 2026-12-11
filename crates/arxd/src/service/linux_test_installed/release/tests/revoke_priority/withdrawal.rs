//! Hold the loss path at the instant the selection becomes visibly closed, before
//! its caller can schedule or run the inverse. Exercise the production commit guard.
#![forbid(unsafe_code)]

use super::{Live, ReleaseDenial, T5, private_temp, smp};
use crate::store::vm::VmStore;
use anyhow::{Result, anyhow};
use std::{sync::mpsc, thread};

#[test]
fn passive_witness_loss_before_checkpoint_rolls_back_preparation() -> Result<()> {
    withdrawn_before_checkpoint(|live| {
        let mut bad = smp(&live.w);
        bad.scope_ok = false;
        let lost = live.gate.observe_active_health(&live.sel, |_| bad);
        assert_eq!(lost.map(|p| p.digest), Some(live.digest));
    })
}

#[test]
fn foreground_witness_loss_before_checkpoint_rolls_back_preparation() -> Result<()> {
    withdrawn_before_checkpoint(|live| {
        let mut bad = smp(&live.w);
        bad.scope_ok = false;
        let result = live
            .gate
            .check_live(&live.sel, &live.bind, Some(live.digest), |_| bad);
        assert_eq!(
            result,
            Err(ReleaseDenial::WitnessLost(
                live.digest,
                live.bind.incarnation()
            ))
        );
    })
}

#[test]
fn unresolved_custody_before_checkpoint_rolls_back_preparation() -> Result<()> {
    withdrawn_before_checkpoint(|live| {
        let lost = live
            .gate
            .latch_unresolved_custody(&live.sel, super::super::NOW_UTC);
        assert_eq!(lost.map(|p| p.digest), Some(live.digest));
    })
}

fn withdrawn_before_checkpoint(withdraw: impl FnOnce(&Live) + Send) -> Result<()> {
    let (release_dir, vm_dir) = (private_temp(), private_temp());
    let live = Live::open(release_dir.path(), 0x59)?;
    let store = VmStore::open(vm_dir.path(), 0)?;
    let grant = live.clone_grant()?;
    let now = super::super::NOW_MONO;
    let hold = || {
        live.gate
            .grants
            .hold_clone_edge(&grant, now)
            .ok_or_else(|| anyhow!("withdrawn clone grant"))
    };
    store.transact_guarded(
        |db| Ok(db.execute_batch("CREATE TEMP TABLE preparation_checkpoint (n INTEGER)")?),
        |_| hold(),
    )?;
    let (published, withdrawn) = mpsc::channel();
    let (finished, resume) = mpsc::channel();
    *live.sel.after_withdrawal.lock().unwrap() = Some(Box::new(move || {
        published.send(()).unwrap();
        resume.recv_timeout(T5).unwrap();
    }));
    thread::scope(|threads| -> Result<()> {
        threads.spawn(|| withdraw(&live));
        withdrawn.recv_timeout(T5)?;
        assert_eq!(live.sel.snapshot().public_release, None);
        let result = store.transact_guarded(
            |db| Ok(db.execute("INSERT INTO preparation_checkpoint VALUES (1)", [])?),
            |_| hold(),
        );
        finished.send(())?;
        let count: i64 = store.read_only(|db| {
            Ok(
                db.query_row("SELECT count(*) FROM preparation_checkpoint", [], |row| {
                    row.get(0)
                })?,
            )
        })?;
        assert_eq!(count, 0, "checkpoint committed after visible withdrawal");
        assert!(result.is_err());
        Ok(())
    })
}
