use super::{
    Action, Host, Reply, Request, Settings, Tools, link, runtime, storage, valid_name, write_new,
};
use crate::{
    config::{Agent, Config},
    local::{self, Endpoint},
    service::Shutdown,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{ffi::OsString, io::Write, path::Path, sync::Arc};
use tokio::task::JoinSet;

const USAGE: &str = "arxd host <command> --dir DIRECTORY [options]
  install                             create a private per-user installation
  check                               validate the local host configuration
  serve [--until-eof]                 run this host, optionally until stdin closes
  invite --name CONTROLLER --file INVITATION
  connect --name TARGET --file INVITATION
  revoke --name CONTROLLER            deny an incoming pairing
  forget --name TARGET                remove an outgoing pairing locally
  list | status TARGET | activity
  build TARGET NAME SECONDS
  service TARGET NAME status|start|stop|restart|health";

/// Run a per-user host command. No paths, addresses or credentials in diagnostics.
#[must_use]
pub fn main(args: &[OsString]) -> i32 {
    if args.len() < 3 || args[1] != "--dir" {
        eprintln!("{USAGE}");
        return 2;
    }
    let Some(verb) = args[0].to_str() else {
        return 2;
    };
    let root = Path::new(&args[2]);
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(anyhow::Error::from)
        .and_then(|rt| rt.block_on(command(verb, root, &args[3..])));
    match result {
        Ok(code) => code,
        Err(error) => {
            // Each context below is a constant supplied by this CLI. Never
            // print the chain (an IO or parse error can include private data).
            if let Some(message) = error.downcast_ref::<Hint>() {
                eprintln!("arxd host: {}", message.0);
            } else {
                eprintln!("arxd host: command failed or refused");
            }
            1
        }
    }
}

#[derive(Debug)]
struct Hint(&'static str);
impl std::fmt::Display for Hint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

async fn command(verb: &str, root: &Path, args: &[OsString]) -> Result<i32> {
    runtime::check_login().context(Hint("use an eligible, non-elevated login"))?;
    if verb == "install" && args.is_empty() {
        install(root).context(Hint(
            "install needs a new absolute directory under an existing local folder",
        ))?;
        println!(
            "Installed. Edit host.json to offer builds and services. Run host serve with the same --dir to start."
        );
        return Ok(0);
    }
    storage::directory(root).context(Hint(
        "a private host directory owned by this login is required",
    ))?;
    match (verb, args) {
        ("serve", []) | ("serve", [_]) if args.is_empty() || args[0] == "--until-eof" => {
            serve(root,!args.is_empty()).await.context(Hint(
                "unable to start or stop cleanly. Check host.json, private endpoints and running processes"
            ))?;
        }
        ("check", []) => {
            let settings = read_settings(root)?;
            config(root).context(Hint("invalid local endpoint or identity"))?;
            let runner = runtime::Runtime::new(settings.builds, settings.services).context(
                Hint("check your programs, working directories and environment"),
            )?;
            ensure!(runner.shutdown().await, "shutdown");
            println!("Local configuration accepted. No service or build started.");
        }
        ("invite" | "connect", [name_flag, name, file_flag, file])
            if name_flag == "--name" && file_flag == "--file" =>
        {
            let alias = peer_name(name)?;
            let path = Path::new(file);
            if verb == "invite" {
                let settings = read_settings(root)?;
                if !settings.share.contains_key(alias) {
                    bail!(Hint("add this controller to share in host.json first"));
                }
                let addr = settings
                    .listen
                    .context(Hint("set a private listen address in host.json first"))?;
                link::invite(root, addr, alias, path).context(Hint(
                    "check the private address, new invitation path and controller grant",
                ))?;
                println!("Invitation created. Transfer privately and use once within 15 minutes.");
            } else {
                link::connect(root,alias,path).await.context(Hint(
                    "check the invitation, name and connection. If pairing is uncertain, revoke it on the host first"
                ))?;
                println!("Connected. Use host status to check the target.");
            }
        }
        ("revoke" | "forget", [flag, name]) if flag == "--name" => {
            let alias = peer_name(name)?;
            if verb == "revoke" {
                link::revoke(root, alias).context(Hint("could not confirm revocation"))?;
                println!("Revoked. Already accepted work may finish.");
            } else {
                storage::remove_private(&root.join(format!("peer-{alias}.json")))
                    .context(Hint("could not forget target"))?;
                println!("Forgot this target locally. Revoke access separately on the other host.");
            }
        }
        _ => {
            let Some((tool, params, budget)) = query(verb, args) else {
                eprintln!("{USAGE}");
                return Ok(2);
            };
            let answer = crate::ci::local_tool(&root.join("client.json"), tool, &params, budget)
                .await
                .context(Hint(
                    "no confirmed reply. Check host serve and activity before repeating work",
                ))?;
            let success = match tool {
                "host_list" | "host_activity" => true,
                _ => matches!(
                    serde_json::from_value::<Reply>(answer.clone()),
                    Ok(Reply::Inventory(_)
                        | Reply::Finished { exit_code: 0 }
                        | Reply::Service {
                            state: super::State::Running
                                | super::State::Stopped
                                | super::State::Starting
                                | super::State::Stopping
                                | super::State::Healthy
                        })
                ),
            };
            writeln!(
                std::io::stdout(),
                "{}",
                serde_json::to_string_pretty(&answer)?
            )?;
            return Ok(i32::from(!success));
        }
    }
    Ok(0)
}

fn peer_name(name: &std::ffi::OsStr) -> Result<&str> {
    name.to_str()
        .filter(|s| valid_name(s) && *s != "local")
        .context(Hint("expected a lowercase peer alias other than local"))
}

fn query(verb: &str, args: &[OsString]) -> Option<(&'static str, Value, std::time::Duration)> {
    let name = |idx: usize| args.get(idx)?.to_str().filter(|s| valid_name(s));
    let (tool, params, request) = match (verb, args) {
        ("list", []) => ("host_list", json!({}), Request::Inventory),
        ("activity", []) => ("host_activity", json!({}), Request::Inventory),
        ("status", [_]) => (
            "host_status",
            json!({"target":name(0)?}),
            Request::Inventory,
        ),
        ("build", [_, _, timeout]) => {
            let timeout_s = timeout.to_str()?.parse::<u32>().ok()?;
            let build = name(1)?;
            (
                "host_build",
                json!({"target":name(0)?,"name":build,"timeout_s":timeout_s}),
                Request::Build {
                    name: build.into(),
                    timeout_s,
                },
            )
        }
        ("service", [_, _, verb]) => {
            let action: Action = serde_json::from_value(verb.to_str()?.into()).ok()?;
            let service = name(1)?;
            (
                "host_service",
                json!({"target":name(0)?,"name":service,"action":action}),
                Request::Service {
                    name: service.into(),
                    action,
                },
            )
        }
        _ => return None,
    };
    request.valid().then(|| {
        (
            tool,
            params,
            request.budget() + std::time::Duration::from_secs(15),
        )
    })
}

fn read_settings(root: &Path) -> Result<Settings> {
    Settings::load(root).context(Hint(
        "invalid host.json. Check permissions, names, grants and field types",
    ))
}

fn install(root: &Path) -> Result<()> {
    let identity = local::vm_supervisor_identity()?;
    let mut secret = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(secret.as_mut()).map_err(|_| anyhow::anyhow!("randomness unavailable"))?;
    let token = zeroize::Zeroizing::new(hex::encode(*secret));
    let hash = hex::encode(Sha256::digest(token.as_bytes()));
    #[cfg(windows)]
    let address = {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|_| anyhow::anyhow!("randomness unavailable"))?;
        format!(r"\\.\pipe\arxcovo-host-{}", hex::encode(salt))
    };
    #[cfg(unix)]
    let address = root
        .join("host.sock")
        .to_str()
        .filter(|s| s.len() <= 100)
        .context("socket path")?
        .to_owned();
    storage::create_directory(root)?;
    let endpoint = Endpoint {
        address,
        client_identity: identity,
    };
    endpoint.validate()?;
    let client = json!({"address":endpoint.address, "expected_server_identity":endpoint.client_identity,"token":token.as_str()});
    let server = json!({"local":{"address":endpoint.address,"client_identity":endpoint.client_identity},
        "agents":[{"principal":"host","token_sha256":hash}],"state_dir":root});
    write_new(
        &root.join("client.json"),
        &serde_json::to_vec_pretty(&client)?,
    )?;
    write_new(
        &root.join("server.json"),
        &serde_json::to_vec_pretty(&server)?,
    )?;
    write_new(
        &root.join("host.json"),
        &serde_json::to_vec_pretty(&json!({
            "version":1,"listen":null,"builds":{},"services":{},"start_on_launch":[],"share":{}
        }))?,
    )?;
    link::init(root)?;
    config(root)?;
    storage::install_binary(root)
}

fn config(root: &Path) -> Result<Config> {
    let config: Config = storage::parse(&root.join("server.json"))?;
    let endpoint = config.local.as_ref().context("local endpoint missing")?;
    ensure!(
        config.listen.is_none()
            && config.dashboard.is_none()
            && config.execution_settings.is_none()
            && config.development_execution.is_none()
            && config.state_dir == root
            && endpoint.client_identity == local::vm_supervisor_identity()?
            && matches!(&config.agents[..],[Agent{principal,..}] if principal=="host"),
        "unexpected host profile"
    );
    #[cfg(unix)]
    ensure!(
        Path::new(&endpoint.address) == root.join("host.sock"),
        "unexpected endpoint"
    );
    #[cfg(windows)]
    ensure!(
        endpoint.address.starts_with(r"\\.\pipe\arxcovo-host-"),
        "unexpected endpoint"
    );
    config.validate()?;
    local::ClientConfig::load(&root.join("client.json"))?;
    Ok(config)
}

async fn serve(root: &Path, until_eof: bool) -> Result<()> {
    let mut settings = read_settings(root)?;
    let config = Arc::new(config(root)?);
    let ipc = local::Listener::bind(config.local.as_ref().context("local endpoint")?)?;
    let listen = settings.listen;
    let startup = std::mem::take(&mut settings.start_on_launch);
    let stop = Shutdown::default();
    let host = Host::new(root, settings, stop.clone())?;
    let mut tasks = JoinSet::new();
    if let Some(address) = listen {
        let target = host.clone();
        let handler: link::Handler = Arc::new(move |alias, request| {
            let target = target.clone();
            Box::pin(async move { target.execute(Some(&alias), request).await })
        });
        tasks.spawn(link::prepare(root.to_owned(), address, stop.clone(), handler).await?);
    }
    tasks.spawn(local::run_host_listener(
        ipc,
        config,
        Tools(host.clone()),
        stop.clone(),
    ));
    let run = async {
        for name in startup {
            let reply = host
                .execute(
                    None,
                    Request::Service {
                        name,
                        action: Action::Start,
                    },
                )
                .await;
            ensure!(
                matches!(
                    reply,
                    Reply::Service {
                        state: super::State::Running
                    }
                ),
                "startup failed"
            );
        }
        stop_signal(until_eof).await
    };
    let result = tokio::select! {
        result=run=>result,
        _=tasks.join_next()=>Err(anyhow::anyhow!("listener stopped")),
    };
    stop.cancel();
    let clean = host.runtime.shutdown().await;
    while let Some(joined) = tasks.join_next().await {
        joined??;
    }
    ensure!(clean, "cleanup unconfirmed");
    result
}

async fn stop_signal(until_eof: bool) -> Result<()> {
    let input = async {
        if !until_eof {
            return std::future::pending::<Result<()>>().await;
        }
        // The runtime must also be able to exit on an OS signal while
        // stdin stays open. A Tokio blocking stdin task would hold it up.
        let (ended, wait) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("host-input".into())
            .spawn(move || {
                let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
                let _ = ended.send(());
            })?;
        wait.await?;
        Ok(())
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        let mut hup = signal(SignalKind::hangup())?;
        tokio::select! {
            r=input=>r?,
            r=tokio::signal::ctrl_c()=>r?,
            _=term.recv()=>{},
            _=hup.recv()=>{},
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_close, ctrl_shutdown};
        let (mut brk, mut close, mut shutdown) = (ctrl_break()?, ctrl_close()?, ctrl_shutdown()?);
        tokio::select! {
            r=input=>r?,
            r=tokio::signal::ctrl_c()=>r?,
            _=brk.recv()=>{},
            _=close.recv()=>{},
            _=shutdown.recv()=>{},
        }
    }
    Ok(())
}
