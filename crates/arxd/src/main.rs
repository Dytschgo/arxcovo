use anyhow::Context;
use std::{path::PathBuf, sync::Arc};

// The static image's ELF entry (ADR 0101, Proof 3): `_arx_entry` validates the
// vector before relocation, refuses reserved near misses with exit status 3,
// stores the role token for Roles 1, 2 and 4, and hands off to `_start`.
// build.rs makes it the entry of the `arxd` binary only. Unlike the library's
// role-gate callers, it is not gated on `not(test)`: Cargo applies
// `rustc-link-arg-bin` to this binary's unit-test harness as well, so that
// harness is also linked with `-e _arx_entry` and needs the symbol. Its
// ordinary test vector classifies as `Ordinary` and hands off to `_start`.
#[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
arx_entry::arx_entry_arxd!();

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "b1-actor") {
        std::process::exit(arxd::service::b1_actor_entry(&args));
    }
    if args.first().is_some_and(|arg| arg == "backup-retire") {
        std::process::exit(arxd::vm::backup_retire_cli(&args[1..]));
    }
    #[cfg(any(unix, all(windows, target_arch = "x86_64")))]
    if args
        .first()
        .is_some_and(|arg| arg == "backup-verify-restore")
    {
        std::process::exit(arxd::vm::backup_verify_restore_cli(&args[1..]));
    }
    if args.first().is_some_and(|arg| arg == "registry-import") {
        std::process::exit(arxd::vm::registry_import_cli(&args[1..]));
    }
    if args.first().is_some_and(|arg| arg == "calm-life-image") {
        std::process::exit(arxd::vm::calm_life_image_cli(&args[1..]));
    }
    if args.first().is_some_and(|arg| arg == "owner-worker") {
        std::process::exit(arxd::service::owner_worker_entry(&args));
    }
    if args.first().is_some_and(|arg| arg == "dashboard-password") {
        if args.len() != 3 || args[1] != "--state-dir" {
            eprintln!("arxd: usage: arxd dashboard-password --state-dir DIRECTORY");
            std::process::exit(2);
        }
        if let Err(error) = arxd::dashboard::set_password(&PathBuf::from(&args[2])) {
            // Display only the password command's fixed outer message.
            eprintln!("arxd: {error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    if let Some(code) = arxd::service::linux_test_private_entry(&args) {
        std::process::exit(code);
    }
    #[cfg(target_os = "linux")]
    if let Some(code) = arxd::service::cluster_broker_entry(&args) {
        std::process::exit(code);
    }
    if let Some(code) = arxd::service::cluster_entry(&args) {
        std::process::exit(code);
    }
    #[cfg(unix)]
    if args.first().is_some_and(|arg| {
        use std::os::unix::ffi::OsStrExt;
        arg.as_bytes().starts_with(b"exec-child") || arg.as_bytes().starts_with(b"tool-probe")
    }) {
        std::process::exit(arxd::unix_shim::entry(&args));
    }
    if args.first().is_some_and(|arg| arg == "service") {
        std::process::exit(arxd::service::owner_cli::service_entry(&args));
    }
    if args.first().is_some_and(|arg| arg == "client-config") {
        std::process::exit(arxd::service::owner_cli::main(&args));
    }
    // The build scheduler (ADR 0106) is a client of already running daemons.
    if args.first().is_some_and(|arg| arg == "ci") {
        std::process::exit(arxd::ci::main(&args[1..]));
    }
    if args.first().is_some_and(|arg| arg == "host") {
        std::process::exit(arxd::hosts::main(&args[1..]));
    }
    if args.first().is_some_and(|arg| arg == "mcp-stdio")
        && (args.len() != 3 || args[1] != "--client-config")
    {
        eprintln!("arxd: usage: arxd mcp-stdio --client-config FILE");
        std::process::exit(2);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("foreground runtime");
    // A separate, one-shot worker. It never serves tools or opens a listener.
    #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
    if args.first().is_some_and(|arg| arg == "actions-vm") {
        std::process::exit(runtime.block_on(arxd::vm::simple::actions_vm(&args[1..])));
    }
    // Simple VM mode (ADR 0105) starts only from this exact flag.
    #[cfg(all(any(target_os = "linux", windows), target_arch = "x86_64"))]
    if args
        .first()
        .is_some_and(|arg| arg == arxd::vm::simple::FLAG)
    {
        if args.len() != 3 || args[1] != "--config" {
            eprintln!("arxd: usage: arxd --simple-vm-mode --config FILE");
            std::process::exit(2);
        }
        let result = runtime.block_on(arxd::vm::simple::run(&PathBuf::from(&args[2])));
        if let Err(error) = result {
            // The owner's own terminal; no token is ever part of an error.
            eprintln!("arxd: simple VM mode: {error:#}");
            std::process::exit(1);
        }
        std::process::exit(0);
    }
    runtime.block_on(foreground());
}

async fn foreground() {
    if let Err(error) = run().await {
        // Only fixed categories, never the source chain (paths/credentials/OS errors).
        let category = error.to_string();
        let safe = match category.as_str() {
            "client-config"
            | "peer-connect-timeout"
            | "peer-connect-or-identity"
            | "peer-auth-timeout"
            | "peer-auth-rejected"
            | "server-config"
            | "server-state"
            | "server-bind"
            | "server-drain-unconfirmed"
            | "server-listener" => category.as_str(),
            _ => "transport-frame-or-io",
        };
        eprintln!("arxd: {safe}");
        std::process::exit(foreground_exit_code(safe));
    }
    // Tokio stdin uses a blocking OS read that cannot be cancelled. Explicitly
    // terminate after transport EOF so a client holding stdin open cannot keep
    // an otherwise finished bridge alive during runtime shutdown.
    std::process::exit(0);
}
fn foreground_exit_code(category: &str) -> i32 {
    if category == "server-config" { 3 } else { 1 }
}
struct BoundListeners {
    local: Option<arxd::local::Listener>,
    http: Option<tokio::net::TcpListener>,
    dashboard: Option<(arxd::dashboard::Listener, axum::Router)>,
}

async fn bind_listeners(
    config: &Arc<arxd::config::Config>,
    activity: &Arc<arxd::store::Activity>,
) -> anyhow::Result<BoundListeners> {
    let local = config
        .local
        .as_ref()
        .map(arxd::local::Listener::bind)
        .transpose()
        .context("server-bind")?;
    let http = if config.listen.is_some() {
        Some(
            arxd::http::bind(config.clone())
                .await
                .context("server-bind")?,
        )
    } else {
        None
    };
    let dashboard = if let Some(settings) = &config.dashboard {
        let listener = arxd::dashboard::Listener::bind(settings)
            .await
            .context("server-bind")?;
        let router = listener
            .router(
                settings,
                activity.clone(),
                &config.state_dir,
                config.execution.clone(),
            )
            .context("server-state")?;
        Some((listener, router))
    } else {
        None
    };
    if local.is_none() && http.is_none() && dashboard.is_none() {
        anyhow::bail!("no configured listener");
    }
    Ok(BoundListeners {
        local,
        http,
        dashboard,
    })
}

async fn run() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 3 && args[0] == "mcp-stdio" && args[1] == "--client-config" {
        let config =
            arxd::local::ClientConfig::load(&PathBuf::from(&args[2])).context("client-config")?;
        return arxd::local::bridge(config).await;
    }
    if args.len() != 2 || args[0] != "--config" {
        anyhow::bail!("invalid arguments");
    }
    let config = match arxd::config::ForegroundConfig::load(&PathBuf::from(&args[1]))
        .context("server-config")?
    {
        arxd::config::ForegroundConfig::Inventory(config) => Arc::new(config),
        arxd::config::ForegroundConfig::TestVms(profile) => {
            return arxd::local::run_vm_profile(profile).await;
        }
    };
    serve_inventory(config).await
}

async fn serve_inventory(config: Arc<arxd::config::Config>) -> anyhow::Result<()> {
    let activity =
        Arc::new(arxd::store::Activity::open(&config.state_dir).context("server-state")?);
    let _vault = config
        .local
        .as_ref()
        .map(|_| arxd::vault::initialize_foreground(&activity, &config.state_dir))
        .transpose()
        .context("server-state")?;
    let BoundListeners {
        local,
        http,
        dashboard,
    } = bind_listeners(&config, &activity).await?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let local_shutdown = arxd::service::Shutdown::default();
    let local_stop = local_shutdown.clone();
    let has_local = local.is_some();
    let has_http = http.is_some();
    let has_dashboard = dashboard.is_some();
    let local_config = config.clone();
    let local_activity = activity.clone();
    let local_run = async move {
        match local {
            Some(listener) => listener
                .run_until(local_config, local_activity, local_stop)
                .await
                .context("server-listener"),
            None => std::future::pending().await,
        }
    };
    let execution = config.execution.clone();
    let dashboard_shutdown = shutdown_rx.clone();
    let dashboard_run = async move {
        match dashboard {
            Some((listener, router)) => listener
                .run(router, dashboard_shutdown)
                .await
                .context("server-listener"),
            None => std::future::pending().await,
        }
    };
    let http_run = async move {
        match http {
            Some(listener) => {
                let router = arxd::http::router(config, listener.local_addr()?, activity);
                serve_http(listener, router, shutdown_rx).await?;
                Ok::<_, anyhow::Error>(())
            }
            None => std::future::pending().await,
        }
    };
    tokio::pin!(local_run, http_run, dashboard_run);
    let (mut result, local_done, http_done, dashboard_done) = tokio::select! {
        result = &mut local_run => (result, true, false, false),
        result = &mut http_run => (result, false, true, false),
        result = &mut dashboard_run => (result, false, false, true),
        _ = tokio::signal::ctrl_c() => (Ok(()), false, false, false),
    };
    if let Some(execution) = &execution {
        execution.shutdown();
    }
    local_shutdown.cancel();
    let _ = shutdown_tx.send(true);
    if has_dashboard && !dashboard_done {
        result = result.and(dashboard_run.await);
    }
    // Stop the listener and join its connection tasks. SDK request handlers are
    // detached from those tasks; drain closes execution admission and waits for
    // every admitted handler's terminal audit.
    if has_local && !local_done {
        result = result.and(local_run.await);
    }
    if has_http && !http_done {
        result = result.and(
            tokio::time::timeout(std::time::Duration::from_secs(5), &mut http_run)
                .await
                .unwrap_or(Ok(())),
        );
    }
    if let Some(execution) = &execution
        && !execution.drain().await
    {
        anyhow::bail!("server-drain-unconfirmed");
    }
    result
}

async fn serve_http(
    listener: tokio::net::TcpListener,
    router: axum::Router,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            let _ = shutdown.changed().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unconfirmed_drain_has_a_nonzero_foreground_exit() {
        assert_eq!(foreground_exit_code("server-drain-unconfirmed"), 1);
        assert_eq!(foreground_exit_code("server-config"), 3);
    }
    #[tokio::test]
    async fn http_shutdown_drains_inflight_response() {
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let (start, finish) = (started.clone(), release.clone());
        let router = axum::Router::new().route(
            "/",
            axum::routing::get(move || async move {
                start.notify_one();
                finish.notified().await;
                "complete"
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let server = tokio::spawn(serve_http(listener, router, rx));
        let request = tokio::spawn(async move {
            reqwest::get(format!("http://{address}/"))
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), started.notified())
            .await
            .unwrap();
        tx.send(true).unwrap();
        assert!(!server.is_finished());
        release.notify_one();
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(5), request)
                .await
                .unwrap()
                .unwrap(),
            "complete"
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
