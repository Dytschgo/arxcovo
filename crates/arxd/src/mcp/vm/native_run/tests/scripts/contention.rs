use super::*;

async fn script_at_a_busy_cutoff(revoke: bool) {
    let h = windows_harness().await;
    let client = h.client(0).await;
    let supervisor = h.supervisor().clone();
    let run = script_run(&h, &client, 680).await;
    let receipt = call(&client, "vm_run_script", run.script(681, "hold", 30)).await;
    assert_eq!(receipt["ok"], true, "{receipt}");
    tokio::time::timeout(Duration::from_secs(5), run.control.held.wait_entered())
        .await
        .unwrap();

    let sampled = run.owner.arm_after_script_cutoff_sample();
    let ledger = LedgerRead::hold(supervisor.clone()).await;
    run.control.held.release();
    tokio::time::timeout(Duration::from_secs(5), sampled)
        .await
        .expect("the guest reply did not reach the final sample")
        .unwrap();
    if revoke {
        run.revoked.store(true, Ordering::SeqCst);
    }
    ledger.release().await;

    run.settled(1).await;
    if !run.owner.witnessed() {
        run.teardown.release();
    }
    let settled = await_operation(&client, &receipt, Duration::from_secs(5)).await;
    if revoke {
        assert_eq!(settled["state"], "interrupted", "{settled}");
        assert_eq!(settled["reason"], "execution_unknown", "{settled}");
        run.teardown_entered().await;
        assert!(!run.owner.witnessed());
    } else {
        assert_eq!(settled["state"], "succeeded", "{settled}");
        assert_eq!(settled["exit_code"], 0, "{settled}");
        assert!(run.owner.witnessed());
        let stop = call(&client, "vm_stop", run.stop(682)).await;
        assert_eq!(stop["ok"], true, "{stop}");
    }
    assert_eq!(run.control.received().len(), 1);
    run.released(&h, &supervisor).await;
    drop(supervisor);
    finish_script_test(h, vec![client], run).await;
}

#[tokio::test]
async fn successful_script_survives_busy_final_ledger_sample() {
    script_at_a_busy_cutoff(false).await;
}

#[tokio::test]
async fn revocation_during_busy_final_ledger_sample_suppresses_success() {
    script_at_a_busy_cutoff(true).await;
}
