//! Pre-Tokio selection of the early Linux TEST bootstrap child and its one-use `SO_COOKIE`
//! enrollment handoff (F-3 §2, ADR 0099).
//!
//! The qualifier and guest providers exec `arxd --linux-test-bootstrap` with fd 0 set to the
//! actor's `SOCK_SEQPACKET` child channel. Before `clone3` the actor stages a one-use, mode
//! 0400 enrollment in its owner-only `/run/arxcovo/installed/runtime/`, named by the kernel
//! `SO_COOKIE` of that child end. The selector takes exactly the bootstrap argv, then:
//!
//! 1. requires fd 0 to be an unnamed `AF_UNIX` `SOCK_SEQPACKET` socket (else usage, exit 2);
//! 2. reads its `SO_COOKIE` and `SO_PEERCRED`: the peer must be the direct parent actor
//!    (`getppid`) running as this process's own non-root owner uid/gid;
//! 3. walks `/run/arxcovo/installed` from `/` without following any link (each ancestor root
//!    owned and not group/other writable, the root itself root 0755) and opens `runtime/` as
//!    an owner:primary 0700 directory;
//! 4. opens the exact cookie leaf without following links and requires a single-link regular
//!    owner:primary 0400 file of bounded length, read in full;
//! 5. unlinks that name and proves the held inode is now unlinked (link count 0), so the
//!    record is consumed exactly once and a swapped name is refused;
//! 6. hands the bytes and its own observations to `linux_bootstrap::native::run` through
//!    `vm::run_bootstrap_handoff`, which decodes them against those observations.
//!
//! There is no shell string, caller-selected executable, path argument or environment input:
//! every refusal exits before any KVM, descriptor-transfer or exec effect. Any other argv is
//! not selected, which leaves `service status` and ordinary dispatch byte-for-byte unchanged.
#![forbid(unsafe_code)]

pub(crate) const BOOTSTRAP_ARG: &str = "--linux-test-bootstrap";

/// `true` only for the exact bootstrap argv (arguments after argv\[0\]).
pub(crate) fn selected(args: &[std::ffi::OsString]) -> bool {
    args.len() == 1 && args[0] == BOOTSTRAP_ARG
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(crate) mod native {
    use super::super::actor::{EXIT_REFUSED, EXIT_USAGE};
    use crate::vm::{BOOTSTRAP_HANDOFF_MAX, bootstrap_handoff_name, run_bootstrap_handoff};
    use rustix::{
        fs::{AtFlags, CWD, FileType, Mode, OFlags, Stat, fstat, fsync, openat, unlinkat},
        net::{AddressFamily, SocketType, getsockname, sockopt},
        process::{getegid, geteuid, getgid, getppid, getuid},
    };
    use std::{
        fs::File,
        io::Read,
        os::fd::{AsFd, BorrowedFd, OwnedFd},
        path::{Component, Path},
    };

    /// The root-owned installed root; its `runtime/` child belongs to the owner.
    pub(crate) const INSTALLED_ROOT: &str = "/run/arxcovo/installed";
    const RUNTIME: &str = "runtime";

    /// Why a selected bootstrap refused.
    #[derive(Debug, Eq, PartialEq)]
    pub(crate) enum Refusal {
        /// fd 0 is not the inherited unnamed seqpacket child channel.
        Usage,
        Refused(&'static str),
    }

    /// A consumed handoff and the child's own observations it must match.
    #[derive(Debug)]
    pub(crate) struct Handoff {
        pub(crate) bytes: Vec<u8>,
        pub(crate) cookie: u64,
        pub(crate) actor: u32,
        pub(crate) owner: (u32, u32),
    }

    /// Whether the inherited fd 0 is a `SOCK_SEQPACKET` socket.
    pub(crate) fn stdin_is_seqpacket() -> bool {
        let stdin = std::io::stdin();
        sockopt::socket_type(stdin.as_fd()).is_ok_and(|kind| kind == SocketType::SEQPACKET)
    }

    /// Runs the selected bootstrap; `None` when the argv does not select it.
    pub(crate) fn entry(args: &[std::ffi::OsString]) -> Option<i32> {
        if !super::selected(args) {
            return None;
        }
        if !stdin_is_seqpacket() {
            return Some(EXIT_USAGE);
        }
        let stdin = std::io::stdin();
        let (Some(owner), Some(parent)) = (own_ids(), getppid()) else {
            return Some(EXIT_REFUSED);
        };
        let Ok(parent) = u32::try_from(parent.as_raw_nonzero().get()) else {
            return Some(EXIT_REFUSED);
        };
        let installed = Path::new(INSTALLED_ROOT);
        let handoff = match consume(stdin.as_fd(), installed, parent, owner) {
            Ok(handoff) => handoff,
            Err(Refusal::Usage) => return Some(EXIT_USAGE),
            Err(Refusal::Refused(_)) => return Some(EXIT_REFUSED),
        };
        match run_bootstrap_handoff(&handoff.bytes, handoff.cookie, handoff.actor, handoff.owner) {
            Ok(never) => match never {},
            Err(_) => Some(EXIT_REFUSED),
        }
    }

    /// The process's single non-root owner identity (real equals effective).
    fn own_ids() -> Option<(u32, u32)> {
        let (uid, gid) = (getuid(), getgid());
        (uid == geteuid() && gid == getegid() && !uid.is_root() && gid.as_raw() != 0)
            .then(|| (uid.as_raw(), gid.as_raw()))
    }

    fn refused<T>(why: &'static str) -> impl FnOnce(T) -> Refusal {
        move |_| Refusal::Refused(why)
    }

    fn mode_of(st: &Stat) -> u32 {
        st.st_mode & 0o7777
    }

    /// Verifies the channel, the peer and the protected leaf, then consumes the leaf once.
    /// Production always requires the root-owned installed ancestry.
    pub(crate) fn consume(
        fd: BorrowedFd<'_>,
        installed: &Path,
        parent: u32,
        owner: (u32, u32),
    ) -> Result<Handoff, Refusal> {
        consume_in(fd, installed, true, parent, owner)
    }

    /// Tests root the same layout under a private directory owned by the test user.
    #[cfg(test)]
    pub(crate) fn consume_unrooted(
        fd: BorrowedFd<'_>,
        installed: &Path,
        parent: u32,
        owner: (u32, u32),
    ) -> Result<Handoff, Refusal> {
        consume_in(fd, installed, false, parent, owner)
    }

    fn consume_in(
        fd: BorrowedFd<'_>,
        installed: &Path,
        root_owned: bool,
        parent: u32,
        owner: (u32, u32),
    ) -> Result<Handoff, Refusal> {
        let unnamed_unix = getsockname(fd).is_ok_and(|addr| {
            addr.address_family() == AddressFamily::UNIX
                && usize::try_from(addr.addr_len())
                    .is_ok_and(|len| len == size_of::<libc::sa_family_t>())
        });
        if sockopt::socket_type(fd) != Ok(SocketType::SEQPACKET) || !unnamed_unix {
            return Err(Refusal::Usage);
        }
        let cookie = sockopt::socket_cookie(fd).map_err(refused("child cookie"))?;
        let peer = sockopt::socket_peercred(fd).map_err(refused("child peer"))?;
        let actor = u32::try_from(peer.pid.as_raw_nonzero().get()).ok();
        if cookie == 0 || actor != Some(parent) || (peer.uid.as_raw(), peer.gid.as_raw()) != owner {
            return Err(Refusal::Refused(
                "child peer is not the owner's parent actor",
            ));
        }
        let root = open_installed(installed, root_owned)?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let runtime = openat(&root, RUNTIME, flags, Mode::empty()).map_err(refused("runtime"))?;
        let st = fstat(&runtime).map_err(refused("runtime"))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory
            || mode_of(&st) != 0o700
            || (st.st_uid, st.st_gid) != owner
        {
            return Err(Refusal::Refused("runtime directory identity"));
        }
        let name = bootstrap_handoff_name(cookie);
        let leaf_flags =
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
        let leaf = openat(&runtime, name.as_str(), leaf_flags, Mode::empty())
            .map_err(refused("handoff leaf"))?;
        let bytes = read_leaf(&leaf, owner)?;
        unlinkat(&runtime, name.as_str(), AtFlags::empty()).map_err(refused("consume"))?;
        // The name we removed must have been the inode we read: one use, no swap.
        if fstat(&leaf).map_err(refused("consume"))?.st_nlink != 0 {
            return Err(Refusal::Refused("handoff leaf was replaced"));
        }
        fsync(&runtime).map_err(refused("consume sync"))?;
        Ok(Handoff {
            bytes,
            cookie,
            actor: parent,
            owner,
        })
    }

    /// Walks `installed` from `/` one component at a time without following any link.
    fn open_installed(installed: &Path, root_owned: bool) -> Result<OwnedFd, Refusal> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut dir = openat(CWD, "/", flags, Mode::empty()).map_err(refused("root"))?;
        let mut parts = installed.components();
        if parts.next() != Some(Component::RootDir) {
            return Err(Refusal::Refused("installed root must be absolute"));
        }
        let ancestor_ok = |st: &Stat| !root_owned || (st.st_uid == 0 && mode_of(st) & 0o022 == 0);
        for part in parts {
            let Component::Normal(name) = part else {
                return Err(Refusal::Refused("installed root component"));
            };
            let st = fstat(&dir).map_err(refused("installed ancestor"))?;
            if !ancestor_ok(&st) {
                return Err(Refusal::Refused("installed ancestor ownership"));
            }
            dir = openat(&dir, name, flags, Mode::empty()).map_err(refused("installed path"))?;
        }
        let st = fstat(&dir).map_err(refused("installed root"))?;
        if root_owned && (st.st_uid, st.st_gid, mode_of(&st)) != (0, 0, 0o755) {
            return Err(Refusal::Refused("installed root identity"));
        }
        Ok(dir)
    }

    /// A single-link regular owner:primary 0400 file of `1..=MAX` bytes, read in full.
    fn read_leaf(leaf: &OwnedFd, owner: (u32, u32)) -> Result<Vec<u8>, Refusal> {
        let st = fstat(leaf).map_err(refused("handoff leaf"))?;
        let len = usize::try_from(st.st_size).unwrap_or(usize::MAX);
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || mode_of(&st) != 0o400
            || (st.st_uid, st.st_gid) != owner
            || st.st_nlink != 1
            || !(1..=BOOTSTRAP_HANDOFF_MAX).contains(&len)
        {
            return Err(Refusal::Refused("handoff leaf identity"));
        }
        let file = File::from(leaf.try_clone().map_err(refused("handoff leaf"))?);
        let mut bytes = Vec::with_capacity(len);
        let limit = u64::try_from(BOOTSTRAP_HANDOFF_MAX + 1).unwrap_or(u64::MAX);
        file.take(limit)
            .read_to_end(&mut bytes)
            .map_err(refused("handoff read"))?;
        if bytes.len() != len {
            return Err(Refusal::Refused("handoff length changed"));
        }
        Ok(bytes)
    }
}

#[cfg(all(
    test,
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "tests/bootstrap.rs"]
mod native_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_bootstrap_argv_is_selected() {
        let os = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
        assert!(selected(&os(&["--linux-test-bootstrap"])));
        for argv in [
            &[][..],
            &["service", "status"][..],
            &["--linux-test-bootstrap", "x"][..],
            &["linux-test-bootstrap"][..],
            &["--linux-test-bootstrap="][..],
            &["linux-test-actor"][..],
        ] {
            assert!(!selected(&os(argv)), "{argv:?}");
        }
    }

    #[cfg(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    ))]
    #[test]
    fn selected_bootstrap_without_seqpacket_or_staged_enrollment_refuses() {
        use super::super::actor::{EXIT_REFUSED, EXIT_USAGE};
        let os = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
        assert_eq!(native::entry(&os(&["service", "status"])), None);
        let code = native::entry(&os(&["--linux-test-bootstrap"]));
        let expected = if native::stdin_is_seqpacket() {
            EXIT_REFUSED
        } else {
            EXIT_USAGE
        };
        assert_eq!(code, Some(expected));
    }
}
