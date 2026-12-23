use super::super::*;
use super::{READ_SAMPLES, Report, Size};
use crate::store::perf::{FIRST_VM, activity_list_limit, seed_activity, seed_vm};
use serde_json::json;
use std::hint::black_box;

fn seed_cpu_history(f: &Fixture, size: Size) -> i64 {
    let minutes = match size {
        Size::Small => 10,
        Size::NearLimit => 1_440,
    };
    for minute in 0..minutes {
        for reading in 0..30 {
            f.state
                .host
                .record_cpu_sample(NOW + minute * 60_000 + reading * 1_000, 25.0);
        }
    }
    f.clock
        .advance(Duration::from_secs(u64::try_from(minutes).unwrap() * 60));
    minutes
}

pub(super) async fn run(report: &mut Report, size: Size) {
    let mut f = Fixture::new();
    let activity = seed_activity(&f.activity, size);
    let limit = activity_list_limit(size);
    let dir = f.dir.path().join("perf-vm");
    let (store, vm) = seed_vm(&dir, size);
    drop(store);
    f.state.vm_catalog = Some(Arc::new(crate::vm::DashboardCatalog::open(&dir).unwrap()));
    f.app = f.state.clone().router();
    f.state.host.settled().await;
    let minutes = seed_cpu_history(&f, size);
    let (cookie, _) = f.login(None).await;
    let host = f.activity.host_id().unwrap();
    let routes = [
        ("hosts", "/api/v1/hosts".to_owned(), json!({"hosts": 1})),
        ("host", format!("/api/v1/hosts/{host}"), json!({"hosts": 1})),
        (
            "cpu_history",
            format!("/api/v1/hosts/{host}/cpu-history?range=24h"),
            json!({"populated_minutes": minutes}),
        ),
        (
            "cpu_history_batch",
            "/api/v1/hosts/cpu-history?range=24h".to_owned(),
            json!({"populated_minutes": minutes}),
        ),
        (
            "activity",
            format!("/api/v1/activity?limit={limit}"),
            activity,
        ),
        ("vms", "/api/v1/vms".to_owned(), vm.clone()),
        ("vm", format!("/api/v1/vms/{}", hex::encode(FIRST_VM)), vm),
    ];
    for (name, path, fixture) in routes {
        let response = f.get(&path, &cookie).await;
        assert_eq!(response.status(), StatusCode::OK, "{name}");
        let data = body(response).await;
        match name {
            "hosts" => assert_eq!(data["hosts"].as_array().unwrap().len(), 1),
            "host" => assert_eq!(data["id"], host),
            "activity" => assert_eq!(
                data["entries"].as_array().unwrap().len(),
                usize::from(limit)
            ),
            "vms" => assert_eq!(data["vms"].as_array().unwrap().len(), size.vm_rows()),
            "vm" => assert_eq!(data["id"], hex::encode(FIRST_VM)),
            "cpu_history" => {
                let points = data["samples"].as_array().unwrap();
                assert_eq!(points.len(), 144);
                let populated = points.iter().filter(|point| !point.is_null()).count();
                assert!(populated >= usize::try_from(minutes / 10).unwrap() - 1);
                assert!(populated > 0);
            }
            "cpu_history_batch" => assert_eq!(data["series"].as_array().unwrap().len(), 1),
            _ => unreachable!(),
        }
        let samples = report
            .measure(READ_SAMPLES, async || {
                let response = f.get(&path, &cookie).await;
                assert_eq!(response.status(), StatusCode::OK);
                black_box(
                    to_bytes(response.into_body(), RESPONSE_LIMIT)
                        .await
                        .unwrap(),
                );
            })
            .await;
        report.add(
            &format!("dashboard.{name}"),
            size.label(),
            &fixture,
            &samples,
        );
    }

    // Isolate the native inventory call also made by the timed host routes.
    if let Size::Small = size {
        let samples = report
            .measure(READ_SAMPLES, async || {
                black_box(sysinfo::Disks::new_with_refreshed_list());
            })
            .await;
        report.add(
            "profile.host_disk_inventory",
            size.label(),
            &json!({}),
            &samples,
        );
    }
}
