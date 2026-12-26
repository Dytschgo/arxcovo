//! `GET /api/v1/simple-vms`, with a real local endpoint behind it.
use super::*;
use crate::{
    local::vm_status::{
        serve,
        tests::{Address, kept, temporary},
    },
    service::Shutdown,
};

const PATH: &str = "/api/v1/simple-vms";

fn fixture(address: Option<&str>) -> Fixture {
    let mut f = Fixture::new();
    f.state.simple_vms = simple_vms::SimpleVms::new(address);
    f.app = f.state.clone().router();
    f
}

async fn reply(f: &Fixture, cookie: &str) -> serde_json::Value {
    let response = f.get(PATH, cookie).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    body(response).await
}

#[tokio::test]
async fn simple_vms_are_disabled_unless_configured() {
    let f = Fixture::new();
    let (cookie, _) = f.login(None).await;
    assert_eq!(
        reply(&f, &cookie).await,
        json!({"status": "disabled", "vms": []})
    );
}

#[tokio::test]
async fn background_refresh_does_not_extend_an_idle_session() {
    let f = Fixture::new();
    let (cookie, _) = f.login(None).await;
    f.clock.advance(Duration::from_hours(11));
    assert_eq!(reply(&f, &cookie).await["status"], "disabled");
    f.clock.advance(Duration::from_hours(1));
    assert_eq!(
        f.get(PATH, &cookie).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn simple_vms_follow_their_daemon_and_never_outlive_it() {
    let address = Address::new();
    let f = fixture(Some(&address.text));
    let (cookie, _) = f.login(None).await;
    let unavailable = json!({"status": "unavailable", "vms": []});
    assert_eq!(reply(&f, &cookie).await, unavailable);

    let stop = Shutdown::default();
    let vms = || Some(vec![temporary(), kept()]);
    let server = tokio::spawn(serve(address.bind(), vms, stop.clone()));
    assert_eq!(
        reply(&f, &cookie).await,
        json!({"status": "connected", "vms": [
            {
                "id": "abababababababababababababababab", "kind": "temporary",
                "state": "running", "vcpus": 2, "memoryMiB": 2048, "diskGiB": 20,
                "internet": false, "expiresInSeconds": 3599,
            },
            {
                "id": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", "kind": "static",
                "state": "stopped", "vcpus": 4, "memoryMiB": 4096, "diskGiB": 40,
                "internet": true, "expiresInSeconds": null,
            },
        ]})
    );
    // They are no part of the dashboard's own VMs.
    assert_eq!(
        body(f.get("/api/v1/vms", &cookie).await).await,
        json!({"vms": []})
    );
    let id = temporary().id;
    assert_eq!(
        f.get(&format!("/api/v1/vms/{id}"), &cookie).await.status(),
        StatusCode::NOT_FOUND
    );

    stop.cancel();
    server.await.unwrap().unwrap();
    assert_eq!(reply(&f, &cookie).await, unavailable);

    let stop = Shutdown::default();
    let listener = address.bind_again().await;
    let server = tokio::spawn(serve(listener, || Some(Vec::new()), stop.clone()));
    assert_eq!(
        reply(&f, &cookie).await,
        json!({"status": "connected", "vms": []})
    );
    stop.cancel();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_daemon_that_hangs_leaves_the_dashboard_usable() {
    let address = Address::new();
    // Bound, but nobody ever answers.
    let _listener = address.bind();
    let f = fixture(Some(&address.text));
    let (cookie, _) = f.login(None).await;
    let lookups = futures_util::future::join_all((0..6).map(|_| reply(&f, &cookie)));
    let other = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        f.get("/api/v1/session", &cookie).await.status()
    };
    let (replies, other) = tokio::join!(lookups, other);
    assert_eq!(other, StatusCode::OK);
    for reply in replies {
        assert_eq!(reply, json!({"status": "unavailable", "vms": []}));
    }
}

#[tokio::test]
async fn simple_vms_need_the_owners_session_and_can_only_be_read() {
    let address = Address::new();
    let f = fixture(Some(&address.text));
    let stop = Shutdown::default();
    let server = tokio::spawn(serve(
        address.bind(),
        || Some(vec![temporary()]),
        stop.clone(),
    ));
    error(
        f.get(PATH, "").await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    )
    .await;
    let bearer = Fixture::request(Method::GET, PATH, None)
        .header("authorization", format!("Bearer {}", "a".repeat(64)));
    let refused = f.send(bearer, Body::empty()).await;
    error(refused, StatusCode::UNAUTHORIZED, "unauthorized").await;

    let (cookie, csrf) = f.login(None).await;
    let foreign =
        Fixture::request(Method::GET, PATH, Some("http://wrong.invalid")).header("cookie", &cookie);
    let refused = f.send(foreign, Body::empty()).await;
    error(refused, StatusCode::FORBIDDEN, "forbidden").await;
    for method in [Method::POST, Method::PUT, Method::DELETE] {
        let write = Fixture::request(method, PATH, Some(ORIGIN))
            .header("cookie", &cookie)
            .header("x-arx-csrf", &csrf);
        let refused = f.send(write, Body::empty()).await;
        error(refused, StatusCode::NOT_FOUND, "not_found").await;
    }
    let id = temporary().id;
    error(
        f.get(&format!("{PATH}/{id}"), &cookie).await,
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await;
    assert_eq!(reply(&f, &cookie).await["status"], "connected");
    stop.cancel();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn only_the_foreground_loopback_dashboard_takes_a_status_address() {
    let address = Address::new();
    let settings = |value: serde_json::Value| -> DashboardConfig {
        let mut config = json!({"listen": "127.0.0.1:0", "dist": ""});
        config
            .as_object_mut()
            .unwrap()
            .extend(value.as_object().unwrap().clone());
        serde_json::from_value(config).unwrap()
    };
    assert!(settings(json!({})).simple_vm_status.is_none());
    let good = settings(json!({"simple_vm_status": address.text}));
    good.validate().unwrap();
    // The installed service never has one.
    assert!(Listener::bind_literal(&good).await.is_err());

    let tls = json!({"authority": "owner.example:4444", "certificates": ["c"], "private_key": "k"});
    let wide = json!({"listen": "0.0.0.0:4444", "tls": tls});
    settings(wide.clone()).validate().unwrap();
    let mut both = wide;
    both["simple_vm_status"] = json!(address.text);
    assert!(settings(both).validate().is_err());
    for bad in ["", "127.0.0.1:80", "relative"] {
        assert!(
            settings(json!({"simple_vm_status": bad}))
                .validate()
                .is_err(),
            "{bad}"
        );
    }
    let list = serde_json::from_value::<DashboardConfig>(
        json!({"listen": "127.0.0.1:0", "dist": "", "simple_vm_status": [address.text]}),
    );
    assert!(list.is_err());

    // Nor may it be the MCP endpoint that this daemon serves itself.
    let dir = directory();
    let config = |local: &str| Config {
        state_dir: dir.path().into(),
        dashboard: Some(good.clone()),
        local: Some(crate::local::vm_status::endpoint(local).unwrap()),
        agents: vec![Agent {
            principal: "agent".into(),
            token_sha256: "a".repeat(64),
        }],
        ..Default::default()
    };
    let other = Address::new();
    config(&other.text).validate().unwrap();
    let refused = config(&address.text).validate().unwrap_err();
    assert!(refused.to_string().contains("endpoint of its own"));
    #[cfg(windows)]
    {
        let shouted = address.text.replace("status", "STATUS");
        assert!(config(&shouted).validate().is_err());
    }
}
