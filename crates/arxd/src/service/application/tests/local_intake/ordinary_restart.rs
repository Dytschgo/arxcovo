use super::*;
use crate::service::native::ordinary::{cleanup_in, publish_in};
use rustix::net::SocketType;
use std::{
    fs::{self, File},
    os::unix::{fs::MetadataExt, net::UnixListener, process::ExitStatusExt},
    process::Stdio,
};
use tokio::process::Command;

const PREVIOUS: &str = "11111111111111111111111111111111";
const SUCCESSOR: &str = "22222222222222222222222222222222";
const CHILD: &str = "ARX_ORDINARY_CRASH_FIXTURE";

fn identity(path: &Path) -> (u64, u64) {
    let stat = path.symlink_metadata().unwrap();
    (stat.dev(), stat.ino())
}

async fn serve(dir: &Path, invocation: &'static str, check: impl FnOnce()) {
    let mut hooks = injected(dir, None);
    hooks.linux_owner = true;
    hooks.local_frames = FramePolicy::StrictTools;
    hooks.invocation = Some(invocation);
    hooks.endpoint.address = dir.join("arxd.sock").to_str().unwrap().into();
    let endpoint = hooks.endpoint.clone();
    let mut app = ServiceApplication::new(hooks);
    let request = Shutdown::default();
    let ready = Arc::new(Notify::new());
    let mut reporter = Report {
        ready: ready.clone(),
        running: false,
    };
    let client = async {
        ready.notified().await;
        let mut raw = connect(&endpoint).await;
        let ordinary = exchange(&mut raw, call("list_hosts", &json!({}))).await;
        assert!(ordinary["result"].is_object());
        assert_invalid(&exchange(&mut raw, call("vm_list", &json!({}))).await);
        check();
        if invocation == PREVIOUS {
            println!("ORDINARY_BOUND");
            std::future::pending::<()>().await;
        }
        request.cancel();
    };
    let (code, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(Host::run(&mut app, request.clone(), &mut reporter), client)
    })
    .await
    .unwrap();
    assert!(reporter.running);
    assert_eq!(code, ExitCode::Clean);
}

#[tokio::test]
async fn sigkill_preserves_disputed_private_names_and_successor_reaches_ready() {
    if let Some(dir) = std::env::var_os(CHILD) {
        crate::unix_ffi::umask(0o077);
        serve(Path::new(&dir), PREVIOUS, || {}).await;
        panic!("predecessor exited without SIGKILL");
    }

    let actor = ("installed/service/actor.sock", SocketType::STREAM);
    let registration = ("installed/registration/launch.sock", SocketType::SEQPACKET);
    for disputed in [
        &[actor][..],
        &[registration][..],
        &[actor, registration][..],
    ] {
        crash_and_restart(disputed).await;
    }
}

async fn crash_and_restart(disputed: &[(&str, SocketType)]) {
    use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags};
    let temp = private_temp();
    let base = temp.path();
    let parent = File::open(base).unwrap();
    // Foreign live listeners of each role's actual type, without manager slots.
    let mut foreign = Vec::new();
    for &(name, kind) in disputed {
        let path = base.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let socket =
            net::socket_with(AddressFamily::UNIX, kind, SocketFlags::CLOEXEC, None).unwrap();
        net::bind(&socket, &SocketAddrUnix::new(&path).unwrap()).unwrap();
        net::listen(&socket, 1).unwrap();
        foreign.push((socket, identity(&path), path));
    }
    let unchanged = || {
        for (_, before, path) in &foreign {
            assert_eq!(identity(path), *before);
        }
    };
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            concat!(
                module_path!(),
                "::sigkill_preserves_disputed_private_names_and_successor_reaches_ready"
            )
            .split_once("::")
            .unwrap()
            .1,
            "--nocapture",
        ])
        .env(CHILD, base)
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    tokio::time::timeout(Duration::from_secs(20), async {
        while !lines
            .next_line()
            .await
            .unwrap()
            .expect("predecessor alive")
            .contains("ORDINARY_BOUND")
        {}
    })
    .await
    .unwrap();
    let public = base.join("arxd.sock");
    let bound = identity(&public);
    assert!(
        cleanup_in(&parent, PREVIOUS).is_err(),
        "live activation lock"
    );
    child.start_kill().unwrap();
    let killed = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(killed.signal(), Some(libc::SIGKILL));
    assert_eq!(identity(&public), bound);
    // The packaged ExecStopPost runs after death, before restart.
    cleanup_in(&parent, PREVIOUS).unwrap();
    assert!(!public.try_exists().unwrap());
    serve(base, SUCCESSOR, unchanged).await;
    assert!(!public.try_exists().unwrap());
    cleanup_in(&parent, SUCCESSOR).unwrap();
    unchanged();
}

#[tokio::test]
async fn failed_start_wrong_activation_and_replacement_never_unlink_foreign_names() {
    let temp = private_temp();
    let parent = File::open(temp.path()).unwrap();
    let public = temp.path().join("arxd.sock");
    let foreign = UnixListener::bind(&public).unwrap();
    let before = identity(&public);
    cleanup_in(&parent, PREVIOUS).unwrap();
    assert!(publish_in(&parent, PREVIOUS).is_err());
    cleanup_in(&parent, PREVIOUS).unwrap();
    assert_eq!(identity(&public), before);
    drop(foreign);
    fs::remove_file(&public).unwrap();
    drop(publish_in(&parent, SUCCESSOR).unwrap());
    let bound = identity(&public);
    cleanup_in(&parent, PREVIOUS).unwrap();
    assert_eq!(identity(&public), bound);
    fs::remove_file(&public).unwrap();
    let _replacement = UnixListener::bind(&public).unwrap();
    let replacement = identity(&public);
    assert_ne!(bound, replacement);
    cleanup_in(&parent, SUCCESSOR).unwrap();
    assert_eq!(identity(&public), replacement);
    assert!(cleanup_in(&parent, "../installed").is_err());
}
