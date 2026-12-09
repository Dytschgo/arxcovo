//! One-use `SO_COOKIE` handoff consumption against a real kernel socket pair and a private
//! copy of the installed layout (owner = the test user, so no root is required).
#![forbid(unsafe_code)]

use super::native::{Handoff, Refusal, consume};
use crate::vm::{BOOTSTRAP_HANDOFF_MAX, bootstrap_handoff_name};
use rustix::{
    net::{AddressFamily, SocketFlags, SocketType, socketpair, sockopt},
    process::{getgid, getpid, getuid},
};
use std::{
    io::Write as _,
    os::{
        fd::{AsFd, OwnedFd},
        unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

struct Fixture {
    _tmp: tempfile::TempDir,
    installed: PathBuf,
    runtime: PathBuf,
    child: OwnedFd,
    _actor: OwnedFd,
    cookie: u64,
    parent: u32,
    owner: (u32, u32),
}

fn mkdir(path: &Path, mode: u32) {
    std::fs::DirBuilder::new().mode(mode).create(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    // Resolve any linked temp ancestor: the walk never follows a link.
    let base = std::fs::canonicalize(tmp.path()).unwrap();
    let installed = base.join("installed");
    let runtime = installed.join("runtime");
    mkdir(&installed, 0o755);
    mkdir(&runtime, 0o700);
    let (actor, child) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let cookie = sockopt::socket_cookie(&child).unwrap();
    // A socket pair's SO_PEERCRED names its creator: this process stands in for the actor.
    let parent = u32::try_from(getpid().as_raw_nonzero().get()).unwrap();
    let owner = (getuid().as_raw(), getgid().as_raw());
    Fixture {
        _tmp: tmp,
        installed,
        runtime,
        child,
        _actor: actor,
        cookie,
        parent,
        owner,
    }
}

impl Fixture {
    fn leaf(&self, cookie: u64) -> PathBuf {
        self.runtime.join(bootstrap_handoff_name(cookie))
    }
    fn stage(&self, cookie: u64, bytes: &[u8], mode: u32) -> PathBuf {
        let path = self.leaf(cookie);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }
    fn consume(&self) -> Result<Handoff, Refusal> {
        consume(
            self.child.as_fd(),
            &self.installed,
            false,
            self.parent,
            self.owner,
        )
    }
}

#[test]
fn valid_handoff_is_consumed_exactly_once() {
    let fx = fixture();
    let leaf = fx.stage(fx.cookie, b"staged enrollment bytes", 0o400);
    let handoff = fx.consume().unwrap();
    assert_eq!(handoff.bytes, b"staged enrollment bytes");
    assert_eq!(
        (handoff.cookie, handoff.actor, handoff.owner),
        (fx.cookie, fx.parent, fx.owner)
    );
    assert!(!leaf.exists(), "consumed by unlink");
    // Replay after the unlink finds nothing to consume.
    assert_eq!(fx.consume().unwrap_err(), Refusal::Refused("handoff leaf"));
}

#[test]
fn wrong_cookie_owner_parent_or_channel_refuses_before_consuming() {
    let fx = fixture();
    let foreign = fx.stage(fx.cookie.wrapping_add(1), b"x", 0o400);
    assert!(fx.consume().is_err(), "leaf named by another cookie");
    assert!(foreign.exists());
    let leaf = fx.stage(fx.cookie, b"x", 0o400);
    let owner = (fx.owner.0.wrapping_add(1), fx.owner.1);
    let peer = consume(fx.child.as_fd(), &fx.installed, false, fx.parent, owner);
    assert!(peer.is_err(), "another owner");
    let parent = consume(fx.child.as_fd(), &fx.installed, false, 1, fx.owner);
    assert!(parent.is_err(), "not the parent actor");
    let (_, stream) = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let usage = consume(stream.as_fd(), &fx.installed, false, fx.parent, fx.owner);
    assert_eq!(usage.unwrap_err(), Refusal::Usage);
    assert!(leaf.exists(), "every refusal left the leaf in place");
    fx.consume().unwrap();
}

#[test]
fn leaf_mode_link_size_and_symlink_refuse_and_stay_staged() {
    for mode in [0o600, 0o440, 0o444, 0o4400] {
        let fx = fixture();
        let leaf = fx.stage(fx.cookie, b"x", mode);
        assert!(fx.consume().is_err(), "{mode:o}");
        assert!(leaf.exists());
    }
    let fx = fixture();
    let leaf = fx.stage(fx.cookie, b"x", 0o400);
    std::fs::hard_link(&leaf, fx.runtime.join("alias")).unwrap();
    assert!(fx.consume().is_err(), "second link");
    std::fs::remove_file(fx.runtime.join("alias")).unwrap();
    fx.consume().unwrap();

    let fx = fixture();
    fx.stage(fx.cookie, &vec![0; BOOTSTRAP_HANDOFF_MAX + 1], 0o400);
    assert!(fx.consume().is_err(), "oversized");
    let fx = fixture();
    fx.stage(fx.cookie, b"", 0o400);
    assert!(fx.consume().is_err(), "empty");

    let fx = fixture();
    let target = fx.runtime.join("target");
    std::fs::write(&target, b"x").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o400)).unwrap();
    std::os::unix::fs::symlink(&target, fx.leaf(fx.cookie)).unwrap();
    assert!(fx.consume().is_err(), "symlinked leaf");
    assert!(target.exists());
}

#[test]
fn runtime_and_installed_identity_and_links_refuse() {
    let fx = fixture();
    fx.stage(fx.cookie, b"x", 0o400);
    std::fs::set_permissions(&fx.runtime, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(fx.consume().is_err(), "runtime 0750");
    std::fs::set_permissions(&fx.runtime, std::fs::Permissions::from_mode(0o700)).unwrap();

    // A linked runtime directory or installed root is never followed.
    let moved = fx.installed.join("real-runtime");
    std::fs::rename(&fx.runtime, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &fx.runtime).unwrap();
    assert!(fx.consume().is_err(), "linked runtime");
    std::fs::remove_file(&fx.runtime).unwrap();
    std::fs::rename(&moved, &fx.runtime).unwrap();

    let linked = fx.installed.with_file_name("linked-installed");
    std::os::unix::fs::symlink(&fx.installed, &linked).unwrap();
    let via_link = consume(fx.child.as_fd(), &linked, false, fx.parent, fx.owner);
    assert!(via_link.is_err(), "linked installed root");
    // The production policy additionally requires the root-owned 0755 installed root.
    if !getuid().is_root() {
        let strict = consume(fx.child.as_fd(), &fx.installed, true, fx.parent, fx.owner);
        assert!(strict.is_err(), "user-owned installed root");
    }
    let relative = consume(
        fx.child.as_fd(),
        Path::new("installed"),
        false,
        fx.parent,
        fx.owner,
    );
    assert!(relative.is_err(), "relative installed root");
    fx.consume().unwrap();
}
