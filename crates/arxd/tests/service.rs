use std::{process::Stdio, time::Duration};

async fn binary(args: &[&str]) -> std::process::Output {
    tokio::time::timeout(
        Duration::from_secs(10),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_arxd"))
            .args(args)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap()
}
#[tokio::test]
async fn service_run_requires_exact_arguments() {
    for args in [
        vec!["service"],
        #[cfg(target_os = "linux")]
        vec!["service", "run"],
        #[cfg(not(target_os = "linux"))]
        vec!["service", "run", "--unit-abi=d2-1"],
        vec!["service", "run", "--unit-abi=d2-2"],
        vec!["service", "run", "--unit-abi=d2-1", "extra"],
        vec!["client-config"],
        vec!["client-config", "new"],
        vec![
            "client-config",
            "new",
            "--principal",
            "marker",
            "--out",
            "marker",
            "extra",
        ],
        vec!["service", "run", "--config", "private-marker"],
        vec!["service", "stop-cleanup"],
        vec!["service", "stop-cleanup", "--unit-abi=d2-2"],
        vec!["service", "stop-cleanup", "--unit-abi=d2-1", "extra"],
        #[cfg(not(target_os = "linux"))]
        vec!["service", "stop-cleanup", "--unit-abi=d2-1"],
        vec!["service", "install", "extra"],
        vec!["service", "run", "extra"],
    ] {
        let output = binary(&args).await;
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, b"arxd: usage\n");
    }
}
#[tokio::test]
async fn service_entry_refuses_unmanaged_or_unprivileged_startup() {
    #[cfg(unix)]
    assert_ne!(
        rustix::process::geteuid().as_raw(),
        0,
        "this fixture must run unprivileged"
    );
    #[cfg(target_os = "linux")]
    let output = {
        let cleanup = binary(&["service", "stop-cleanup", "--unit-abi=d2-1"]).await;
        assert_eq!(cleanup.status.code(), Some(4));
        assert!(cleanup.stdout.is_empty());
        binary(&["service", "run", "--unit-abi=d2-1"]).await
    };
    #[cfg(not(target_os = "linux"))]
    let output = binary(&["service", "run"]).await;
    assert!(output.stdout.is_empty());
    #[cfg(windows)]
    {
        assert_eq!(output.status.code(), Some(10));
        assert_eq!(output.stderr, b"arxd: service-manager-required\n");
    }
    #[cfg(unix)]
    {
        assert_eq!(output.status.code(), Some(4));
        assert_eq!(output.stderr, b"arxd: service-permissions\n");
    }
}
