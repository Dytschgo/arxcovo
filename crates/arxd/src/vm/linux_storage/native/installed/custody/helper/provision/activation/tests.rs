//! Real filesystem seqpacket listeners. The test runner owns the fixture tree
//! and a separate process takes the role of the enrolled unit.
#![forbid(unsafe_code)]

use super::super::resource::fd_identity as identity;
use super::channel::Endpoint;
use super::*;
use rustix::{
    fs::FlockOperation,
    net::{RecvFlags, UCred},
    process::{getgid, getuid},
};
use std::{
    fs::{File, create_dir, hard_link, remove_file, rename},
    os::unix::fs::symlink,
    path::Path,
};

const SCOPE: Id = [0x2b; 16];
const ROOT: &str = "ARX_HANDOFF_FIXTURE";

fn by() -> Instant {
    Instant::now() + TIMEOUT
}

fn observer() -> Target {
    Target::Observer {
        scope: SCOPE,
        gid: getgid().as_raw(),
    }
}

fn fixture() -> Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    fs::chmod(dir.path(), Mode::from_raw_mode(0o700))?;
    create_dir(dir.path().join("run"))?;
    fs::chmod(dir.path().join("run"), Mode::from_raw_mode(0o755))?;
    Ok(dir)
}

fn check_mode(path: &Path, mode: u32) -> Result<()> {
    let st = fs::stat(path)?;
    assert_eq!(st.st_mode & 0o7777, mode);
    assert_eq!(
        (st.st_uid, st.st_gid),
        (getuid().as_raw(), getgid().as_raw())
    );
    Ok(())
}

#[test]
fn handoff_names_refuse_foreign_listeners_and_only_reclaim_locked_stale_sockets() -> Result<()> {
    let temp = fixture()?;
    let base = temp.path();
    let installed = base.join("run/arxcovo/installed");
    let scope = installed.join("observer").join(hex::encode(SCOPE));
    // Both handoff locks must be independent of the direct manager locks.
    let _writer = Tree::fixture(base)?.listen(Endpoint::Writer)?;
    let _p0 = Tree::fixture(base)?.listen(Endpoint::P0)?;
    for (target, dir, name, dir_mode, socket_mode) in [
        (
            Target::Relay,
            installed.join("writer-provision"),
            "provision.sock",
            0o700,
            0o600,
        ),
        (observer(), scope, "handoff.sock", 0o710, 0o660),
    ] {
        let listen = || Tree::fixture(base)?.listen(target);
        let connect = || Tree::fixture(base)?.connect(target, by());
        let path = dir.join(name);
        let listener = listen()?;
        check_mode(&dir, dir_mode)?;
        check_mode(&path, socket_mode)?;
        assert_eq!(fs::stat(&path)?.st_nlink, 1);
        assert!(listen().is_err());
        drop(listener);
        assert!(!path.exists());

        let lock = File::open(&dir)?;
        let address = format!("/proc/self/fd/{}/{name}", lock.as_raw_fd());
        let foreign = socket()?;
        net::bind(&foreign, &SocketAddrUnix::new(address.as_str())?)?;
        fs::chmod(&path, Mode::from_raw_mode(socket_mode))?;
        net::listen(&foreign, 4)?;
        let pin = fs::open(&path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?;
        assert!(listen().is_err());
        let _connected = connect()?;
        assert_eq!(fs::stat(&path)?.st_ino, identity(&pin)?.1);
        drop(foreign);

        fs::flock(&lock, FlockOperation::NonBlockingLockExclusive)?;
        assert!(listen().is_err());
        assert_eq!(fs::stat(&path)?.st_ino, identity(&pin)?.1);
        drop(lock);

        let alias = dir.join("saved");
        rename(&path, &alias)?;
        symlink(&alias, &path)?;
        assert!(listen().is_err());
        assert!(connect().is_err());
        assert!(path.is_symlink());
        remove_file(&path)?;
        hard_link(&alias, &path)?;
        assert!(listen().is_err());
        remove_file(&alias)?;
        fs::chmod(&dir, Mode::from_raw_mode(dir_mode | 0o002))?;
        assert!(listen().is_err());
        fs::chmod(&dir, Mode::from_raw_mode(dir_mode))?;
        assert_eq!(fs::stat(&path)?.st_ino, identity(&pin)?.1);
        let replacement = listen()?;
        assert_ne!(fs::stat(&path)?.st_ino, identity(&pin)?.1);
        let _live = connect()?;
        drop(replacement);
        assert!(!path.exists());
    }
    check_mode(&installed.join("observer"), 0o711)?;
    Ok(())
}

#[test]
fn handoff_peer() -> Result<()> {
    let Some(root) = std::env::var_os(ROOT) else {
        return Ok(());
    };
    let tree = Tree::fixture(Path::new(&root))?;
    if std::env::var("ARX_HANDOFF_ROLE")? == "relay" {
        // Even a matching relay cannot substitute another activation socket.
        let wrong = tree.connect(Endpoint::Writer, by())?;
        assert!(forward_fd(&tree, &wrong, by()).is_err());
        forward_fd(&tree, &std::io::stdin(), by())?;
    } else {
        let received = observer_input(&tree, SCOPE, getgid().as_raw(), by())?;
        assert_eq!(
            identity(&received)?.1.to_string(),
            std::env::var("ARX_HANDOFF_INODE")?
        );
    }
    Ok(())
}

fn child(base: &Path, role: &str) -> Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("--exact")
        .arg(format!(
            "{}::handoff_peer",
            module_path!().split_once("::").unwrap().1
        ))
        .env(ROOT, base)
        .env("ARX_HANDOFF_ROLE", role);
    Ok(command)
}

fn rejected(first: &OwnedFd) -> Result<()> {
    let mut byte = [0; 1];
    // Closing an unread seqpacket request can reset the connection.
    assert!(matches!(
        net::recv(first, &mut byte, RecvFlags::DONTWAIT),
        Ok((0, _)) | Err(rustix::io::Errno::CONNRESET)
    ));
    Ok(())
}

#[test]
fn writer_relay_discards_foreign_first_peer_and_invalid_activation() -> Result<()> {
    let temp = fixture()?;
    let base = temp.path();
    let tree = Tree::fixture(base)?;
    let _direct = Tree::fixture(base)?.listen(Endpoint::Writer)?;
    let listener = Tree::fixture(base)?.listen(Target::Relay)?;
    // Same IDs as the relay but the wrong process. Queue it before spawning.
    let first = tree.connect(Target::Relay, by())?;
    let input = tree.connect(Endpoint::Writer, by())?;
    let expected = identity(&input)?;
    manager::send_record(
        &first,
        &Transfer { challenge: [1; 16] },
        &[input.as_fd()],
        by(),
    )?;
    let mut relay = child(base, "relay")?.stdin(Stdio::from(input)).spawn()?;
    let deadline = by();
    let activation = receive_relay(&listener, deadline, |fd, _| {
        ensure!(identity(fd)? == expected, UNCONFIRMED);
        Ok(())
    })?;
    assert!(Instant::now() < deadline);
    assert_eq!(identity(&activation)?, expected);
    rejected(&first)?;
    assert!(relay.wait()?.success());
    Ok(())
}

#[test]
fn observer_discards_foreign_first_peer_before_pinned_child_handoff() -> Result<()> {
    let temp = fixture()?;
    let base = temp.path();
    let tree = Tree::fixture(base)?;
    let _direct = Tree::fixture(base)?.listen(Endpoint::P0)?;
    let listener = Tree::fixture(base)?.listen(observer())?;
    for target in [
        Target::Observer {
            scope: [0; 16],
            gid: getgid().as_raw(),
        },
        Target::Observer {
            scope: SCOPE,
            gid: getgid().as_raw() ^ 1,
        },
    ] {
        assert!(tree.connect(target, by()).is_err());
    }
    let first = tree.connect(observer(), by())?;
    let second = tree.connect(observer(), by())?;
    let full = Instant::now() + Duration::from_millis(20);
    assert!(tree.connect(observer(), full).is_err());
    assert!(Instant::now() >= full);
    let end = tree.connect(Endpoint::P0, by())?;
    let mut child = child(base, "observer")?
        .env("ARX_HANDOFF_INODE", identity(&end)?.1.to_string())
        .spawn()?;
    let peer = LivePeer::pin(UCred {
        pid: Pid::from_raw(child.id().try_into()?).ok_or(UNCONFIRMED)?,
        uid: getuid(),
        gid: getgid(),
    })?;
    let deadline = by();
    deliver(&listener, &peer, &end, deadline, || peer.check())?;
    assert!(Instant::now() < deadline);
    rejected(&first)?;
    rejected(&second)?;
    assert!(child.wait()?.success());
    Ok(())
}
