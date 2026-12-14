use super::*;
use crate::service::{
    config::{self, Rights},
    native::ordinary::{StopFixture, cleanup_in, publish_in},
    owner_plan::UNIT,
    post_stop_receipt::{
        Activation, RECEIPT, id,
        linux::{open_in, read},
    },
    unix::bootstrap::stop_profile,
};
use rustix::{
    net::SocketType,
    process::{getegid, geteuid},
};
use std::{
    ffi::OsString,
    fs::{self, File},
    os::unix::{fs::MetadataExt, net::UnixListener, process::ExitStatusExt},
    process::Stdio,
};
use tokio::process::Command;

const PREVIOUS: &str = "11111111111111111111111111111111";
const SUCCESSOR: &str = "22222222222222222222222222222222";
const CHILD: &str = "ARX_ORDINARY_CRASH_FIXTURE";

const BOOT: [u8; 16] = [0x1b; 16];
const GENERATION: [u8; 32] = [0x3d; 32];

fn activation(invocation: &str) -> Activation {
    Activation {
        boot: BOOT,
        invocation: id(invocation).unwrap(),
        generation: GENERATION,
    }
}

/// The packaged post-stop of an activation whose `service run` published
/// its `open` receipt. A clean exit completes it `done`; any refusal
/// leaves it `open`.
fn post_stop(parent: &File, invocation: &str, rights: Rights, bound: u64, nnp: bool) -> i32 {
    let state = private_temp();
    let held = File::open(state.path()).unwrap();
    open_in(&held, &activation(invocation)).unwrap();
    let code = post_stop_in(parent, &held, invocation, rights, bound, nnp);
    let receipt = read(&held, RECEIPT).unwrap();
    if code == ExitCode::Clean as i32 {
        assert_eq!(receipt, Some(activation(invocation).done()));
    } else {
        assert_eq!(receipt, Some(activation(invocation).open()));
    }
    code
}

fn post_stop_in(
    parent: &File,
    state: &File,
    invocation: &str,
    rights: Rights,
    bound: u64,
    nnp: bool,
) -> i32 {
    let mut command = std::str::from_utf8(UNIT)
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("ExecStopPost="))
        .unwrap()
        .split(' ');
    assert_eq!(command.next(), Some("/usr/local/libexec/arxcovo/arxd"));
    let args: Vec<_> = command.map(OsString::from).collect();
    assert_eq!(args, ["service", "stop-cleanup", "--unit-abi=d2-2"]);
    let mut wire = config::tests::fixture();
    wire["rights"] = serde_json::to_value(rights).unwrap();
    StopFixture {
        parent: parent.try_clone().unwrap(),
        invocation: invocation.into(),
        inventory: serde_json::to_vec(&wire).unwrap(),
        profile: stop_profile(bound, nnp),
        written: std::cell::Cell::default(),
        state: state.try_clone().unwrap(),
        boot: BOOT,
        generation: GENERATION,
    }
    .dispatch(&args)
}

fn standard_stop(parent: &File, invocation: &str) -> i32 {
    post_stop(parent, invocation, Rights::Standard, 0x1c1, true)
}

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
async fn sigkill_packaged_post_stop_preserves_disputed_names_and_successor_reaches_ready() {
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
                "::sigkill_packaged_post_stop_preserves_disputed_names_and_successor_reaches_ready"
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
    assert_eq!(standard_stop(&parent, PREVIOUS), ExitCode::Layout as i32);
    child.start_kill().unwrap();
    let killed = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(killed.signal(), Some(libc::SIGKILL));
    assert_eq!(identity(&public), bound);
    // The packaged ExecStopPost runs after death, before restart.
    assert_eq!(standard_stop(&parent, PREVIOUS), ExitCode::Clean as i32);
    assert!(!public.try_exists().unwrap());
    serve(base, SUCCESSOR, unchanged).await;
    assert!(!public.try_exists().unwrap());
    assert_eq!(standard_stop(&parent, SUCCESSOR), ExitCode::Clean as i32);
    unchanged();
}

#[tokio::test]
async fn post_stop_checks_live_bound_and_inventory_before_cleanup_including_admin() {
    let temp = private_temp();
    let parent = File::open(temp.path()).unwrap();
    let public = temp.path().join("arxd.sock");
    let pin = temp.path().join(format!(".arxd-{PREVIOUS}/pin"));
    let stop = |rights, bound, nnp| post_stop(&parent, PREVIOUS, rights, bound, nnp);
    // Even without an activation, a rejected start must not pass its stop gate.
    assert_eq!(stop(Rights::Standard, 0xc1, true), ExitCode::Layout as i32);
    drop(publish_in(&parent, PREVIOUS, geteuid(), getegid()).unwrap());
    let original = identity(&public);
    for (rights, bound, nnp, expected) in [
        (Rights::Standard, 0xc1, true, ExitCode::Layout),
        (Rights::Standard, 0xc0, true, ExitCode::Layout),
        (Rights::Standard, 0x1c1, false, ExitCode::Layout),
        (Rights::Standard, 0x3ff, false, ExitCode::Config),
        (Rights::Admin, 0x1c1, true, ExitCode::Config),
    ] {
        assert_eq!(stop(rights, bound, nnp), expected as i32);
        assert_eq!(identity(&public), original);
        assert_eq!(identity(&pin), original);
    }
    assert_eq!(stop(Rights::Admin, 0x3ff, false), ExitCode::Clean as i32);
    assert!(!public.try_exists().unwrap());
    assert!(!pin.try_exists().unwrap());
}

#[tokio::test]
async fn first_public_socket_visibility_has_client_ownership_and_private_mode() {
    use rustix::{
        fs::{getxattr_query, inotify},
        io::Errno,
        process::Uid,
    };
    const MASK_CHILD: &str = "ARX_SOCKET_MASK_FIXTURE";
    if std::env::var_os(MASK_CHILD).is_none() {
        // Process-wide umask must not affect concurrent tests.
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                concat!(
                    module_path!(),
                    "::first_public_socket_visibility_has_client_ownership_and_private_mode"
                )
                .split_once("::")
                .unwrap()
                .1,
                "--nocapture",
            ])
            .env(MASK_CHILD, "1")
            .output()
            .await
            .unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(String::from_utf8_lossy(&child.stdout).contains("SOCKET_METADATA_CHECKED"));
        return;
    }
    crate::unix_ffi::umask(0o077);
    let temp = private_temp();
    let parent = File::open(temp.path()).unwrap();
    let public = temp.path().join("arxd.sock");
    let events =
        inotify::init(inotify::CreateFlags::NONBLOCK | inotify::CreateFlags::CLOEXEC).unwrap();
    inotify::add_watch(
        &events,
        temp.path(),
        inotify::WatchFlags::CREATE | inotify::WatchFlags::MOVED_TO | inotify::WatchFlags::ATTRIB,
    )
    .unwrap();
    let owner = if geteuid() == Uid::ROOT {
        Uid::from_raw(1001)
    } else {
        // On an unprivileged runner the positive case keeps our own UID.
        // A different, unavailable owner must fail without any public event.
        if !rustix::thread::capabilities(None)
            .unwrap()
            .effective
            .contains(rustix::thread::CapabilitySet::CHOWN)
        {
            assert!(publish_in(&parent, SUCCESSOR, Uid::ROOT, getegid()).is_err());
            assert!(!public.try_exists().unwrap());
            assert_eq!(standard_stop(&parent, SUCCESSOR), ExitCode::Clean as i32);
        }
        geteuid()
    };
    let binding = publish_in(&parent, PREVIOUS, owner, getegid()).unwrap();
    let info = public.symlink_metadata().unwrap();
    assert_eq!(info.mode() & 0o7777, 0o600);
    assert_eq!(
        (info.uid(), info.gid()),
        (owner.as_raw(), getegid().as_raw())
    );
    assert_eq!(
        getxattr_query(&public, c"system.posix_acl_access"),
        Err(Errno::NODATA)
    );
    assert_eq!(
        identity(&public),
        identity(&temp.path().join(format!(".arxd-{PREVIOUS}/pin")))
    );
    // The parent sees a single prepared arrival, never a create followed by
    // a public chmod/chown. Drain synchronously while the listener is held.
    let mut buffer = [std::mem::MaybeUninit::uninit(); 512];
    let mut reader = inotify::Reader::new(events, &mut buffer);
    let mut changes = Vec::new();
    loop {
        match reader.next() {
            Ok(event) if event.file_name() == Some(c"arxd.sock") => changes.push(event.events()),
            Ok(_) => {}
            Err(Errno::AGAIN) => break,
            Err(error) => panic!("socket watch: {error}"),
        }
    }
    assert_eq!(changes, [inotify::ReadFlags::MOVED_TO]);
    drop(binding);
    assert_eq!(standard_stop(&parent, PREVIOUS), ExitCode::Clean as i32);
    println!("SOCKET_METADATA_CHECKED");
}

#[tokio::test]
async fn failed_start_wrong_activation_and_replacement_never_unlink_foreign_names() {
    let temp = private_temp();
    let parent = File::open(temp.path()).unwrap();
    let public = temp.path().join("arxd.sock");
    let foreign = UnixListener::bind(&public).unwrap();
    let before = identity(&public);
    cleanup_in(&parent, PREVIOUS).unwrap();
    assert!(publish_in(&parent, PREVIOUS, geteuid(), getegid()).is_err());
    let activation = temp.path().join(format!(".arxd-{PREVIOUS}"));
    assert_eq!(
        identity(&activation.join("pin")),
        identity(&activation.join("staged"))
    );
    cleanup_in(&parent, PREVIOUS).unwrap();
    assert!(!activation.try_exists().unwrap());
    assert_eq!(identity(&public), before);
    drop(foreign);
    fs::remove_file(&public).unwrap();
    drop(publish_in(&parent, SUCCESSOR, geteuid(), getegid()).unwrap());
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

/// ADR 0101: the post-stop completes the receipt `done` only as its last
/// step, after cleanup and every profile check, and only for its own boot,
/// invocation and generation. Every refusal leaves the previous receipt.
#[tokio::test]
async fn post_stop_completion_receipt_binds_its_own_activation() {
    let temp = private_temp();
    let parent = File::open(temp.path()).unwrap();
    let public = temp.path().join("arxd.sock");
    let stop =
        |state: &File, bound| post_stop_in(&parent, state, PREVIOUS, Rights::Standard, bound, true);
    let foreign = [
        // A start refused before its `open` receipt: no receipt at all.
        None,
        // The previous activation's open: a start refused before its write.
        Some(activation(SUCCESSOR)),
        // An open of the other generation (interrupted upgrade or rollback).
        Some(Activation {
            generation: [0x4e; 32],
            ..activation(PREVIOUS)
        }),
        // An open of an earlier boot with a reused invocation.
        Some(Activation {
            boot: [0x6a; 16],
            ..activation(PREVIOUS)
        }),
    ];
    for open in foreign {
        let state = private_temp();
        let held = File::open(state.path()).unwrap();
        if let Some(open) = open {
            open_in(&held, &open).unwrap();
        }
        let before = read(&held, RECEIPT).unwrap();
        drop(publish_in(&parent, PREVIOUS, geteuid(), getegid()).unwrap());
        assert_eq!(stop(&held, 0x1c1), ExitCode::Layout as i32);
        // Cleanup itself completed; only the evidence is withheld.
        assert!(!public.try_exists().unwrap());
        assert_eq!(read(&held, RECEIPT).unwrap(), before);
    }

    let state = private_temp();
    let held = File::open(state.path()).unwrap();
    open_in(&held, &activation(PREVIOUS)).unwrap();
    drop(publish_in(&parent, PREVIOUS, geteuid(), getegid()).unwrap());
    // A refused profile check runs no cleanup and leaves the receipt open.
    assert_eq!(stop(&held, 0xc1), ExitCode::Layout as i32);
    assert!(public.try_exists().unwrap());
    assert_eq!(
        read(&held, RECEIPT).unwrap(),
        Some(activation(PREVIOUS).open())
    );
    // The same activation's clean post-stop completes the receipt.
    assert_eq!(stop(&held, 0x1c1), ExitCode::Clean as i32);
    assert!(!public.try_exists().unwrap());
    assert_eq!(
        read(&held, RECEIPT).unwrap(),
        Some(activation(PREVIOUS).done())
    );
    // A repeated post-stop of that activation keeps the same bytes.
    assert_eq!(stop(&held, 0x1c1), ExitCode::Clean as i32);
    assert_eq!(
        read(&held, RECEIPT).unwrap(),
        Some(activation(PREVIOUS).done())
    );
}

#[tokio::test]
async fn post_stop_refuses_an_unsafe_open_receipt() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let temp = private_temp();
    let parent = File::open(temp.path()).unwrap();
    let bytes = activation(PREVIOUS).open();
    for label in ["symlink", "hardlink", "mode", "oversize", "malformed"] {
        let state = private_temp();
        let held = File::open(state.path()).unwrap();
        let open = state.path().join(RECEIPT);
        let write = |path: &Path, bytes: &[u8]| {
            fs::write(path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        };
        match label {
            "symlink" => {
                write(&state.path().join("target"), &bytes);
                symlink("target", &open).unwrap();
            }
            "hardlink" => {
                write(&open, &bytes);
                fs::hard_link(&open, state.path().join("alias")).unwrap();
            }
            "mode" => {
                write(&open, &bytes);
                fs::set_permissions(&open, fs::Permissions::from_mode(0o644)).unwrap();
            }
            "oversize" => write(&open, &[b'x'; 257]),
            _ => write(&open, &bytes[..bytes.len() - 1]),
        }
        let before = identity(&open);
        assert_eq!(
            post_stop_in(&parent, &held, PREVIOUS, Rights::Standard, 0x1c1, true),
            ExitCode::Layout as i32,
            "{label}"
        );
        // The refused object is neither completed nor replaced.
        assert_eq!(identity(&open), before, "{label}");
        let mut names: Vec<_> = fs::read_dir(state.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        let mut expected = vec![OsString::from(RECEIPT)];
        match label {
            "symlink" => expected.push("target".into()),
            "hardlink" => expected.push("alias".into()),
            _ => {}
        }
        expected.sort();
        assert_eq!(names, expected, "{label}");
    }
}
