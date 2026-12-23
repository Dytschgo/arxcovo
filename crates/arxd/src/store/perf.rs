use super::{Activity, ListActivity, vm};
use crate::{
    dashboard::tests::{
        perf::{PRINCIPAL, READ_SAMPLES, Report, Size, Timer, WRITE_SAMPLES, page_count},
        private_dir,
    },
    service::application::tests::private_temp,
    vm::{Action, Id, Status},
};
use rusqlite::params;
use serde_json::{Value, json};
use std::{hint::black_box, path::Path};

pub(crate) const NOW: i64 = 1_795_435_200_000;
pub(crate) const FIRST_VM: Id = [1; 16];

pub(crate) fn seed_activity(store: &Activity, size: Size) -> Value {
    let actions = size.activity_rows();
    let reads = match size {
        Size::Small => 2,
        // Leave one slot for the caller's audited list cursor.
        Size::NearLimit => 199,
    };
    let mut db = store.db.lock().unwrap();
    let tx = db.transaction().unwrap();
    let mut insert = tx.prepare(
        "INSERT INTO activity(principal,actor_kind,class,tool,outcome,started_at_ms,finished_at_ms)
         VALUES (?1,'agent',?2,?3,'succeeded',?4,?4)",
    ).unwrap();
    for (class, tool, count) in [
        ("action", "run_command", actions),
        ("read", "list_hosts", reads),
    ] {
        for _ in 0..count {
            insert
                .execute(params![PRINCIPAL, class, tool, NOW])
                .unwrap();
        }
    }
    drop(insert);
    tx.commit().unwrap();
    json!({"action_rows": actions, "read_rows": reads, "initial_pages": page_count(&db)})
}

pub(crate) fn activity_list_limit(size: Size) -> u8 {
    match size {
        Size::Small => 10,
        Size::NearLimit => 50,
    }
}

pub(crate) async fn activity(report: &mut Report, size: Size) {
    let dir = private_temp();
    let store = Activity::open(dir.path()).unwrap();
    let fixture = seed_activity(&store, size);
    let cursor = store.start(PRINCIPAL, "list_activity").unwrap();
    let args = ListActivity {
        limit: activity_list_limit(size),
        before_id: None,
        include_reads: false,
    };
    let samples = report
        .measure(READ_SAMPLES, async || {
            let page = store.list(PRINCIPAL, cursor, &args).unwrap();
            assert_eq!(page.activities.len(), usize::from(args.limit));
            black_box(page);
        })
        .await;
    report.add("store.activity.list", size.label(), &fixture, &samples);

    let samples = report
        .measure(WRITE_SAMPLES, async || {
            let id = store.start(PRINCIPAL, "run_command").unwrap();
            store.finish(black_box(id), "succeeded").unwrap();
        })
        .await;
    page_count(&store.db.lock().unwrap());
    report.add(
        "store.activity.append_and_finish",
        size.label(),
        &fixture,
        &samples,
    );
}

pub(crate) fn seed_vm(dir: &Path, size: Size) -> (vm::VmStore, Value) {
    private_dir(dir);
    let store = vm::VmStore::open(dir, NOW).unwrap();
    let vm_rows = size.vm_rows();
    let snapshots: u8 = match size {
        Size::Small => 1,
        Size::NearLimit => 2,
    };
    let receipts = match size {
        Size::Small => 0,
        Size::NearLimit => 128,
    };
    let pages = store.transact(|tx| {
        tx.execute("INSERT INTO vm_templates VALUES(zeroblob(16),1,zeroblob(32),zeroblob(32),zeroblob(32),1024)", [])?;
        for vm in 1..=u8::try_from(vm_rows).unwrap() {
            let id = [vm; 16];
            tx.execute(
                "INSERT INTO vm_instances(id,template,principal,expires_ms,state,dashboard_cpus,dashboard_memory)
                 VALUES(?1,zeroblob(16),?2,?3,1,4,4096)",
                params![id, PRINCIPAL, NOW + 172_800_000],
            )?;
            for snapshot in 1..=snapshots {
                tx.execute(
                    "INSERT INTO vm_snapshots(vm,id,ready,dashboard_created_ms) VALUES(?1,?2,1,?3)",
                    params![id, [snapshot; 16], NOW],
                )?;
            }
        }
        for receipt in 1..=receipts {
            tx.execute(
                "INSERT INTO activity(principal,actor,vm,action,started_ms,status,finished_ms,terminal_order)
                 VALUES(?1,'agent',?2,3,?3,1,?3,?4)",
                params![PRINCIPAL, FIRST_VM, NOW, receipt],
            )?;
        }
        Ok(page_count(tx))
    }).unwrap();
    (
        store,
        json!({"vm_rows": vm_rows, "snapshots_per_vm": snapshots, "receipt_rows": receipts, "initial_pages": pages}),
    )
}

pub(crate) async fn vm(report: &mut Report, size: Size) {
    let dir = private_temp();
    let path = dir.path().join("vm");
    let (store, fixture) = seed_vm(&path, size);

    let samples = report
        .measure(READ_SAMPLES, async || {
            let rows = store
                .read_only(|db| vm::vm_status_rows(db, PRINCIPAL, None, None, 50, NOW, None))
                .unwrap();
            assert_eq!(rows.len(), size.vm_rows());
            black_box(rows);
        })
        .await;
    report.add("store.vm.status", size.label(), &fixture, &samples);

    drop(store);
    let mut samples = Vec::new();
    let (warmup, count) = report.sample_counts(WRITE_SAMPLES);
    for index in 0..warmup + count {
        let timer = Timer::start();
        let reopened = vm::VmStore::open(&path, NOW).unwrap();
        let sample = timer.stop();
        drop(reopened);
        if index >= warmup {
            samples.push(sample);
        }
    }
    report.add("startup.vm_store.reopen", size.label(), &fixture, &samples);

    let store = vm::VmStore::open(&path, NOW).unwrap();
    let samples = report
        .measure(WRITE_SAMPLES, async || {
            store
                .transact(|db| {
                    let id = vm::activity(db, PRINCIPAL, FIRST_VM, Action::Start, NOW)?;
                    vm::finish(db, id, Status::Succeeded, NOW, None)
                })
                .unwrap();
        })
        .await;
    store.read_only(|db| Ok(page_count(db))).unwrap();
    report.add(
        "store.vm.audit_transaction",
        size.label(),
        &fixture,
        &samples,
    );
}
