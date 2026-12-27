//! Against real processes: this test binary runs itself as the program. Each
//! one locks a file for as long as it lives, which shows it without its id.
use super::*;
use std::{
    fs::{File, TryLockError},
    io::{Read, Write},
    path::Path,
    process::Command,
};
use tempfile::TempDir;

const ACTION: &str = "ARX_HOST_FIXTURE";
/// Any shell or wrong quoting would change this.
const VERBATIM: &str = r#"a  "b" $HOME %PATH% * ; \"#;
/// Longer than any test, but not for ever if one leaves it behind.
const HELD: Duration = Duration::from_mins(3);

fn plain(path: &Path) -> PathBuf {
    if cfg!(windows) {
        path.to_owned()
    } else {
        path.canonicalize().unwrap()
    }
}

fn fixture(dir: &TempDir, action: &str) -> Recipe {
    let module = module_path!().split_once("::").unwrap().1;
    Recipe {
        program: plain(&std::env::current_exe().unwrap()),
        cwd: plain(dir.path()),
        args: vec!["--exact".into(), format!("{module}::fixture_child")],
        env: BTreeMap::from([(ACTION.into(), action.into())]),
    }
}

fn recipes<const N: usize>(items: [(&str, Recipe); N]) -> BTreeMap<String, Recipe> {
    items.map(|(name, recipe)| (name.to_owned(), recipe)).into()
}

/// Without the login check, because CI on Windows is elevated.
fn runtime<const B: usize, const S: usize>(
    builds: [(&str, Recipe); B],
    services: [(&str, Recipe); S],
) -> Runtime {
    Runtime::checked(recipes(builds), recipes(services)).unwrap()
}

fn held(path: &Path) -> bool {
    File::options()
        .read(true)
        .append(true)
        .open(path)
        .is_ok_and(|file| matches!(file.try_lock(), Err(TryLockError::WouldBlock)))
}

async fn until(reached: impl Fn() -> bool) {
    for _ in 0..1500 {
        if reached() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("not reached in time");
}

async fn until_alive(dir: &TempDir, names: &[&str]) {
    until(|| names.iter().all(|name| held(&dir.path().join(name)))).await;
}

async fn until_gone(dir: &TempDir, names: &[&str]) {
    until(|| !names.iter().any(|name| held(&dir.path().join(name)))).await;
}

/// The part of `fixture` that runs in the program itself.
#[test]
fn fixture_child() {
    let Ok(action) = std::env::var(ACTION) else {
        return;
    };
    let code = match action.as_str() {
        "facts" => i32::from(!runs_as_configured()),
        "hold" => hold("main"),
        "member" => hold("member"),
        "tree" => {
            start_member();
            hold("main")
        }
        "leave" => {
            start_member();
            0
        }
        code => code.parse().unwrap(),
    };
    std::process::exit(code);
}

fn hold(name: &str) -> i32 {
    // Apart from the lock, which keeps readers out on Windows.
    let mut starts = File::options()
        .append(true)
        .create(true)
        .open(format!("{name}-starts"))
        .unwrap();
    writeln!(starts, "started").unwrap();
    let file = File::options()
        .read(true)
        .append(true)
        .create(true)
        .open(name)
        .unwrap();
    file.lock().unwrap();
    thread::sleep(HELD);
    1
}

/// Wait for the member to be ready, but let the fixture exit before it.
fn start_member() {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(std::env::args_os().skip(1))
        .env(ACTION, "member")
        .spawn()
        .unwrap();
    while !held(Path::new("member")) {
        assert!(child.try_wait().unwrap().is_none(), "member exited early");
        thread::sleep(Duration::from_millis(10));
    }
    // Reap an early exit without making the leader wait on a live member.
    thread::spawn(move || child.wait());
}

fn runs_as_configured() -> bool {
    // The system itself may add variables with these names.
    let variables: BTreeMap<_, _> = std::env::vars()
        .filter(|(name, _)| !name.starts_with('=') && !name.starts_with("__CF"))
        .collect();
    let expected = [(ACTION, "facts"), ("ARX_VERBATIM", VERBATIM)];
    let expected: BTreeMap<_, _> = expected.map(|(k, v)| (k.to_owned(), v.to_owned())).into();
    let mut input = Vec::new();
    variables == expected
        && std::env::args().next_back().as_deref() == Some(VERBATIM)
        && Path::new("here").is_file()
        && matches!(std::io::stdin().read_to_end(&mut input), Ok(0))
        && contained()
}

#[cfg(windows)]
fn contained() -> bool {
    true
}

#[cfg(unix)]
fn contained() -> bool {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let fact = |wanted: &str| status.lines().any(|line| line == wanted);
        if !fact("NoNewPrivs:\t1") || !fact("CapAmb:\t0000000000000000") {
            return false;
        }
    }
    rustix::process::getpgrp() == rustix::process::getpid()
}

#[test]
fn a_recipe_holds_nothing_but_its_four_fields() {
    let parse = serde_json::from_str::<Recipe>;
    let recipe = parse(r#"{"program": "/app", "cwd": "/"}"#).ok().unwrap();
    assert!(recipe.args.is_empty() && recipe.env.is_empty());
    assert!(parse(r#"{"program": "/app"}"#).is_err());
    assert!(parse(r#"{"program": "/app", "cwd": "/", "shell": true}"#).is_err());
}

#[test]
fn unsafe_recipes_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let good = fixture(&dir, "0");
    check(&good).unwrap();
    let refused = |change: &dyn Fn(&mut Recipe)| {
        let mut recipe = good.clone();
        change(&mut recipe);
        check(&recipe).is_err()
    };
    assert!(refused(&|recipe| recipe.program = "app.exe".into()));
    assert!(refused(&|recipe| recipe.program = recipe.cwd.clone()));
    assert!(refused(
        &|recipe| recipe.program = recipe.cwd.join("missing.exe")
    ));
    assert!(refused(&|recipe| recipe.cwd = ".".into()));
    assert!(refused(&|recipe| recipe.cwd = recipe.program.clone()));
    assert!(refused(&|recipe| recipe.cwd = recipe.cwd.join("..")));
    assert!(refused(&|recipe| recipe.args.push("a\0b".into())));
    assert!(refused(
        &|recipe| recipe.args = vec![String::new(); MAX_ITEMS + 1]
    ));
    assert!(refused(&|recipe| recipe
        .args
        .push("x".repeat(MAX_TEXT_BYTES))));
    for name in ["", "A=B", "A\0"] {
        assert!(refused(&|recipe| {
            recipe.env.insert(name.into(), String::new());
        }));
    }
}

#[cfg(windows)]
#[test]
fn windows_refuses_batch_files_and_ambiguous_names() {
    let dir = tempfile::tempdir().unwrap();
    let good = fixture(&dir, "0");
    for name in ["app.cmd", "app.bat", "app.com", "app"] {
        let program = dir.path().join(name);
        std::fs::write(&program, "").unwrap();
        assert!(
            check(&Recipe {
                program,
                ..good.clone()
            })
            .is_err(),
            "{name}"
        );
    }
    let verbatim = good.program.canonicalize().unwrap();
    let mut dotted = good.program.clone().into_os_string();
    dotted.push(".");
    for program in [verbatim, dotted.into()] {
        assert!(
            check(&Recipe {
                program,
                ..good.clone()
            })
            .is_err()
        );
    }
    let mut twice = good;
    twice.env.insert("Path".into(), String::new());
    check(&twice).unwrap();
    twice.env.insert("PATH".into(), String::new());
    assert!(check(&twice).is_err());

    assert!(os::ordinary_account("S-1-5-21-1-2-3-1001"));
    assert!(os::ordinary_account("S-1-12-1-1-2-3-4"));
    for service in [
        "S-1-5-18",
        "S-1-5-19",
        "S-1-5-20",
        "S-1-5-80-1-2",
        "S-1-5-82-1",
    ] {
        assert!(!os::ordinary_account(service), "{service}");
    }
}

#[cfg(unix)]
#[test]
fn unix_refuses_links_and_files_that_others_control() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    let root = plain(dir.path());
    let program = root.join("app");
    std::fs::write(&program, "").unwrap();
    let good = Recipe {
        program: program.clone(),
        ..fixture(&dir, "0")
    };
    for (mode, usable) in [
        (0o755, true),
        (0o644, false),
        (0o757, false),
        (0o4755, false),
        (0o2755, false),
        (0o700, true),
    ] {
        std::fs::set_permissions(&program, PermissionsExt::from_mode(mode)).unwrap();
        assert_eq!(check(&good).is_ok(), usable, "{mode:o}");
    }
    let (link, open) = (root.join("link"), root.join("open"));
    symlink(&program, &link).unwrap();
    assert!(
        check(&Recipe {
            program: link.clone(),
            ..good.clone()
        })
        .is_err()
    );
    std::fs::remove_file(&link).unwrap();
    symlink(&root, &link).unwrap();
    assert!(
        check(&Recipe {
            cwd: link,
            ..good.clone()
        })
        .is_err()
    );
    std::fs::create_dir(&open).unwrap();
    for (mode, usable) in [(0o777, false), (0o1777, true)] {
        std::fs::set_permissions(&open, PermissionsExt::from_mode(mode)).unwrap();
        let cwd = open.clone();
        assert_eq!(
            check(&Recipe {
                cwd,
                ..good.clone()
            })
            .is_ok(),
            usable
        );
    }
}

#[test]
fn a_runtime_needs_valid_names_a_bounded_list_and_an_ordinary_login() {
    let dir = tempfile::tempdir().unwrap();
    let recipe = fixture(&dir, "0");
    let none = BTreeMap::new;
    let named = |name: &str| recipes([(name, recipe.clone())]);
    assert!(Runtime::checked(named("app"), named("app")).is_ok());
    assert!(Runtime::checked(named(""), none()).is_err());
    assert!(Runtime::checked(none(), named("../app")).is_err());
    let many: BTreeMap<_, _> = (0..=MAX_RECIPES)
        .map(|n| (format!("app{n}"), recipe.clone()))
        .collect();
    assert!(Runtime::checked(many, none()).is_err());

    assert_eq!(
        Runtime::new(none(), none()).is_ok(),
        check_login().is_ok(),
        "the login is checked first"
    );
    if crate::client_config::elevated().ok().unwrap() {
        assert!(check_login().is_err());
    }
}

#[tokio::test]
async fn a_build_runs_exactly_as_configured_and_reports_its_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("here"), "").unwrap();
    let mut facts = fixture(&dir, "facts");
    facts.args.push(VERBATIM.into());
    facts.env.insert("ARX_VERBATIM".into(), VERBATIM.into());
    let runtime = runtime([("facts", facts), ("seven", fixture(&dir, "7"))], []);
    assert_eq!(runtime.build("facts", 60).await, BuildResult::Exited(0));
    assert_eq!(runtime.build("seven", 60).await, BuildResult::Exited(7));

    assert_eq!(runtime.build("other", 60).await, BuildResult::Refused);
    for timeout in [0, MAX_BUILD_SECONDS + 1] {
        assert_eq!(runtime.build("seven", timeout).await, BuildResult::Refused);
    }
    assert_eq!(
        runtime.service("seven", "start").await,
        ServiceState::Refused
    );
}

#[tokio::test]
async fn a_timeout_ends_the_whole_build_and_frees_the_slot() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime(
        [("tree", fixture(&dir, "tree")), ("ok", fixture(&dir, "0"))],
        [],
    );
    let alive = until_alive(&dir, &["main", "member"]);
    let (result, ()) = tokio::join!(runtime.build("tree", 10), alive);
    assert_eq!(result, BuildResult::TimedOut);
    until_gone(&dir, &["main", "member"]).await;
    assert_eq!(runtime.build("ok", 60).await, BuildResult::Exited(0));
}

#[tokio::test]
async fn nothing_outlives_a_program_that_ended_by_itself() {
    let dir = tempfile::tempdir().unwrap();
    let leave = fixture(&dir, "leave");
    let runtime = runtime([("leave", leave.clone())], [("leave", leave)]);
    assert_eq!(runtime.build("leave", 60).await, BuildResult::Exited(0));
    until_gone(&dir, &["member"]).await;

    std::fs::remove_file(dir.path().join("member")).unwrap();
    runtime.service("leave", "start").await;
    until(|| dir.path().join("member").exists()).await;
    let run = runtime.lock().runs[&Slot::Service("leave".into())].clone();
    until(|| run.done()).await;
    until_gone(&dir, &["member"]).await;
    let status = runtime.service("leave", "status").await;
    assert_eq!(status, ServiceState::Stopped);
}

#[tokio::test]
async fn a_dropped_call_keeps_the_only_slot_until_the_build_is_over() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Arc::new(runtime(
        [("tree", fixture(&dir, "tree")), ("ok", fixture(&dir, "0"))],
        [],
    ));
    let call = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.build("tree", 120).await }
    });
    until_alive(&dir, &["main", "member"]).await;
    assert_eq!(runtime.build("ok", 60).await, BuildResult::Busy);
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    assert_eq!(runtime.build("ok", 60).await, BuildResult::Busy);
    assert!(held(&dir.path().join("main")));

    assert!(runtime.shutdown().await);
    until_gone(&dir, &["main", "member"]).await;
    assert_eq!(runtime.build("ok", 60).await, BuildResult::Refused);
}

#[tokio::test]
async fn a_service_is_started_once_and_stopped_with_all_it_started() {
    let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let runtime = runtime(
        [],
        [
            ("tree", fixture(&dir, "tree")),
            ("other", fixture(&other, "hold")),
        ],
    );
    let call = |action| runtime.service("tree", action);
    assert_eq!(call("status").await, ServiceState::Stopped);
    assert_eq!(call("stop").await, ServiceState::Stopped);
    assert_eq!(call("reload").await, ServiceState::Refused);
    assert_eq!(
        runtime.service("unknown", "status").await,
        ServiceState::Refused
    );
    assert_eq!(
        runtime.service("other", "start").await,
        ServiceState::Running
    );
    until_alive(&other, &["main"]).await;

    let started = tokio::join!(call("start"), call("start"), call("start"));
    let running = ServiceState::Running;
    assert_eq!(started, (running, running, running));
    until_alive(&dir, &["main", "member"]).await;
    assert_eq!(call("start").await, running);
    assert_eq!(call("restart").await, running);
    let starts = || std::fs::read_to_string(dir.path().join("main-starts")).unwrap();
    until(|| starts().lines().count() == 2).await;
    until_alive(&dir, &["main", "member"]).await;
    assert_eq!(call("status").await, running);
    assert_eq!(call("stop").await, ServiceState::Stopped);
    assert_eq!(call("status").await, ServiceState::Stopped);
    until_gone(&dir, &["main", "member"]).await;
    assert_eq!(starts().lines().count(), 2, "one start and one restart");

    assert!(held(&other.path().join("main")), "another service goes on");
    assert!(runtime.shutdown().await);
    assert!(runtime.shutdown().await);
    until_gone(&other, &["main"]).await;
    for action in ["start", "restart"] {
        let state = runtime.service("other", action).await;
        assert_eq!(state, ServiceState::Refused);
    }
    let state = runtime.service("other", "status").await;
    assert_eq!(state, ServiceState::Stopped);
}

#[tokio::test]
async fn a_service_that_ends_or_cannot_launch_has_failed_until_it_is_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let program = plain(dir.path()).join("app.exe");
    std::fs::write(&program, "").unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(
        &program,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let removed = Recipe {
        program: program.clone(),
        ..fixture(&dir, "0")
    };
    let runtime = runtime(
        [("removed", removed.clone())],
        [("removed", removed), ("crash", fixture(&dir, "3"))],
    );
    std::fs::remove_file(program).unwrap();
    assert_eq!(runtime.build("removed", 60).await, BuildResult::Refused);
    let state = runtime.service("removed", "start").await;
    assert_eq!(state, ServiceState::Failed);

    runtime.service("crash", "start").await;
    let run = runtime.lock().runs[&Slot::Service("crash".into())].clone();
    until(|| run.done()).await;
    for (action, state) in [
        ("status", ServiceState::Failed),
        ("stop", ServiceState::Stopped),
        ("status", ServiceState::Stopped),
    ] {
        assert_eq!(runtime.service("crash", action).await, state, "{action}");
    }
}

#[tokio::test]
async fn dropping_the_runtime_ends_builds_and_services() {
    let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let runtime = runtime(
        [("tree", fixture(&one, "tree"))],
        [("tree", fixture(&two, "tree"))],
    );
    let call = tokio::time::timeout(Duration::from_millis(1), runtime.build("tree", 120));
    assert!(call.await.is_err());
    let state = runtime.service("tree", "start").await;
    assert_eq!(state, ServiceState::Running);
    until_alive(&one, &["main", "member"]).await;
    until_alive(&two, &["main", "member"]).await;
    let runs: Vec<_> = runtime.lock().runs.values().cloned().collect();
    drop(runtime);
    assert!(runs.iter().all(Run::done));
    until_gone(&one, &["main", "member"]).await;
    until_gone(&two, &["main", "member"]).await;
}

#[tokio::test]
async fn an_unconfirmed_cleanup_is_unknown_and_keeps_its_slot() {
    let dir = tempfile::tempdir().unwrap();
    let ok = fixture(&dir, "0");
    let runtime = runtime([("ok", ok.clone())], [("ok", ok)]);
    let (phase, watched) = watch::channel(Phase::Lingering);
    let run = Run {
        stop: Arc::default(),
        phase: watched,
    };
    for slot in [Slot::Build, Slot::Service("ok".into())] {
        runtime.lock().runs.insert(slot, run.clone());
    }
    assert_eq!(runtime.build("ok", 60).await, BuildResult::Busy);
    for action in ["status", "start", "stop", "restart", "status"] {
        let state = runtime.service("ok", action).await;
        assert_eq!(state, ServiceState::Unknown, "{action}");
    }

    phase.send_replace(Phase::Done(End::Stopped));
    assert_eq!(runtime.build("ok", 60).await, BuildResult::Exited(0));
    let state = runtime.service("ok", "status").await;
    assert_eq!(state, ServiceState::Stopped);

    phase.send_replace(Phase::Lingering);
    assert!(!runtime.shutdown().await);
    runtime.lock().runs.clear();
}
