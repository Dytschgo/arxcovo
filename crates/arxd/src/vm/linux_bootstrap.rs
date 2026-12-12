//! Dormant early Linux TEST bootstrap. Installed dispatch owns enrollment,
//! selects this entry before starting a runtime, and exits on any refusal.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), allow(dead_code))]

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(super) mod channel;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(super) mod handoff;
pub(super) mod manifest;
pub(super) mod wire;

use std::io;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
pub(super) mod native {
    #![forbid(unsafe_code)]

    use super::{
        channel::{ChildChannel, OwnerIds, Session, Wait},
        invalid,
        manifest::Manifest,
        wire::{Binding, Role},
    };
    use crate::{
        service::owner_cli::set_empty_signal_mask,
        vm::{
            linux_cgroup_spawn::native::PreparedExec, linux_kvm::probe_current_owner_kvm,
            linux_kvm_seccomp::install_qualifier_filter,
        },
    };
    use rustix::{fs::fstatfs, process::Pid};
    use std::{
        convert::Infallible,
        ffi::CString,
        fs::File,
        io::{self, Read},
        os::fd::{AsFd, OwnedFd},
    };

    /// Passed solely by the protected installed entry. It must verify the
    /// service/actor invocation and workload domain, including guest rights,
    /// before calling this helper. Arguments come from the reviewed role plan.
    /// The control socket cannot select these values or supply exec strings.
    pub(in crate::vm) struct Enrollment {
        pub(in crate::vm) binding: Binding,
        pub(in crate::vm) manifest: Manifest,
        pub(in crate::vm) actor: Pid,
        pub(in crate::vm) child_cookie: u64,
        pub(in crate::vm) owner: OwnerIds,
        pub(in crate::vm) argv: Vec<CString>,
        pub(in crate::vm) envp: Vec<CString>,
    }

    #[cfg_attr(
        test,
        allow(dead_code, reason = "requires the installed owner and KVM")
    )]
    pub(in crate::vm) fn run(enrollment: Enrollment, wait: &Wait<'_>) -> io::Result<Infallible> {
        let Enrollment {
            binding,
            manifest,
            actor,
            child_cookie,
            owner,
            argv,
            envp,
        } = enrollment;
        wait.check()?;
        let before = Status::read()?;
        before.check_installation(owner)?;
        normalize_signals(&before)?;
        let session = Session::new(manifest.layout(), binding)?;
        let stdin = io::stdin();
        let child =
            ChildChannel::inherit(stdin.as_fd(), child_cookie, session, actor, owner, wait)?;
        let exec = exchange(child, wait, |fds| {
            let exec = manifest.hold(fds)?.prepare(argv, envp)?;
            wait.check()?;
            let kvm = probe_current_owner_kvm(owner.uid.as_raw(), owner.gid.as_raw())
                .map_err(|_| invalid("bootstrap KVM probe refused"))?;
            if kvm.api_version() != 12 {
                return Err(invalid("bootstrap KVM version"));
            }
            let policy = match binding.role {
                Role::Qualifier => install_qualifier_filter()?,
                Role::Guest => [0; 32],
            };
            Ok((exec, policy))
        })?;
        wait.check()?;
        exec.exec()
    }

    /// Budget for the whole early handshake once the child has consumed its handoff.
    const HANDOFF_BUDGET: std::time::Duration = std::time::Duration::from_secs(15);

    /// Decodes the consumed one-use handoff against what the selected bootstrap child observed
    /// itself (fd 0's cookie, its parent actor's `SO_PEERCRED` pid and its own owner ids), then
    /// runs the bootstrap. Returns only on refusal; success replaces the process image.
    pub(crate) fn run_handoff(
        bytes: &[u8],
        cookie: u64,
        actor: u32,
        owner: (u32, u32),
    ) -> io::Result<Infallible> {
        let observed = super::handoff::Observed {
            cookie,
            actor,
            owner,
        };
        let enrollment = super::handoff::decode(bytes, observed)?;
        // Bind the staged argv to the reviewed role plan before any KVM or exec effect.
        if !super::handoff::reviewed(&enrollment) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bootstrap handoff argv is not the reviewed role plan",
            ));
        }
        let cancelled = || false;
        let wait = Wait::new(std::time::Instant::now() + HANDOFF_BUDGET, &cancelled);
        run(enrollment, &wait)
    }

    pub(super) fn exchange(
        child: ChildChannel<'_>,
        wait: &Wait<'_>,
        prepare: impl FnOnce(Vec<OwnedFd>) -> io::Result<(PreparedExec, [u8; 32])>,
    ) -> io::Result<PreparedExec> {
        let (ready, rights) = child.receive_setup(wait)?;
        let (exec, policy) = prepare(rights)?;
        let go = ready.send_ready(policy, wait)?;
        go.receive_go(wait)?;
        Ok(exec)
    }

    #[cfg(test)]
    pub(in crate::vm) fn exec_fixture(
        manifest: &Manifest,
        binding: Binding,
        actor: Pid,
        cookie: u64,
        owner: OwnerIds,
        wait: &Wait<'_>,
        progress: Option<&std::path::Path>,
    ) -> io::Result<Infallible> {
        use super::manifest::native::{prepare_fixture, verify_fixture_descriptors};
        use crate::vm::linux_kvm_seccomp::install_fixture_qualifier_filter;
        use rustix::event::{PollFd, PollFlags, Timespec, poll};

        clear_signal_mask()?;
        let stdin = io::stdin();
        // Wait for Setup to autobind the actor's PASSCRED socket.
        let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
        let timeout = Timespec {
            tv_sec: 10,
            tv_nsec: 0,
        };
        if poll(&mut fds, Some(&timeout))? != 1 || !fds[0].revents().contains(PollFlags::IN) {
            return Err(invalid("fixture setup missing"));
        }
        let session = Session::new(manifest.layout(), binding)?;
        let child = ChildChannel::inherit(stdin.as_fd(), cookie, session, actor, owner, wait)?;
        let (ready, fds) = child.receive_setup(wait)?;
        verify_fixture_descriptors(manifest, &fds)?;
        let exec = prepare_fixture(
            manifest.layout(),
            &fds,
            vec![c"fixture-qmp".to_owned()],
            vec![],
        )?;
        let policy = install_fixture_qualifier_filter()?;
        if let Some(dir) = progress {
            std::fs::write(dir.join("ready-prepared"), b"")?;
            while !dir.join("allow-ready").exists() {
                wait.check()?;
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        let go = ready.send_ready(policy, wait)?;
        if let Some(dir) = progress {
            std::fs::write(dir.join("ready-sent"), b"")?;
        }
        go.receive_go(wait)?;
        exec.exec()
    }

    const STATUS_BOUND: u64 = 32 * 1024;

    pub(super) struct Status(String);

    impl Status {
        pub(super) fn read() -> io::Result<Self> {
            let file = File::open("/proc/thread-self/status")?;
            if fstatfs(&file)?.f_type != libc::PROC_SUPER_MAGIC {
                return Err(invalid("bootstrap status is outside procfs"));
            }
            let mut bytes = Vec::new();
            file.take(STATUS_BOUND + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > STATUS_BOUND || !bytes.ends_with(b"\n") || !bytes.is_ascii() {
                return Err(invalid("invalid bounded bootstrap status"));
            }
            String::from_utf8(bytes)
                .map(Self)
                .map_err(|_| invalid("invalid bootstrap status"))
        }

        fn field(&self, key: &str) -> io::Result<&str> {
            let mut fields = self.0.lines().filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                (name == key).then(|| value.trim())
            });
            match (fields.next(), fields.next()) {
                (Some(value), None) => Ok(value),
                _ => Err(invalid("missing or duplicate bootstrap status field")),
            }
        }

        pub(super) fn mask(&self, key: &str) -> io::Result<u64> {
            let value = self.field(key)?;
            if value.len() != 16 {
                return Err(invalid("invalid bootstrap signal or capability mask"));
            }
            u64::from_str_radix(value, 16).map_err(|_| invalid("invalid bootstrap mask"))
        }

        fn check_installation(&self, owner: OwnerIds) -> io::Result<()> {
            let exact_ids = |key, expected| -> io::Result<bool> {
                Ok(self
                    .field(key)?
                    .split_ascii_whitespace()
                    .map(str::parse::<u32>)
                    .eq([expected; 4].map(Ok)))
            };
            if owner.uid.is_root()
                || owner.gid.as_raw() == 0
                || !exact_ids("Uid", owner.uid.as_raw())?
                || !exact_ids("Gid", owner.gid.as_raw())?
                || !self.field("Groups")?.is_empty()
                || self.field("NoNewPrivs")? != "1"
            {
                return Err(invalid("bootstrap owner profile mismatch"));
            }
            for set in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
                if self.mask(set)? != 0 {
                    return Err(invalid("bootstrap capabilities are present"));
                }
            }
            Ok(())
        }

        fn check_dispositions(&self) -> io::Result<()> {
            const fn bit(signal: i32) -> u64 {
                1 << (signal - 1)
            }
            // The Rust entry starts with ignored SIGPIPE and may install
            // stack-overflow handlers. SIGCHLD must be in neither mask.
            const RUNTIME_CAUGHT: u64 = bit(libc::SIGSEGV) | bit(libc::SIGBUS);
            if self.field("Threads")? != "1"
                || self.mask("SigIgn")? != bit(libc::SIGPIPE)
                || self.mask("SigCgt")? & !RUNTIME_CAUGHT != 0
            {
                return Err(invalid("unexpected bootstrap signal dispositions"));
            }
            Ok(())
        }
    }

    fn normalize_signals(before: &Status) -> io::Result<()> {
        before.check_dispositions()?;
        clear_signal_mask()?;
        Status::read()?.check_dispositions()
    }

    pub(super) fn clear_signal_mask() -> io::Result<()> {
        set_empty_signal_mask()?;
        if Status::read()?.mask("SigBlk")? != 0 {
            return Err(invalid("bootstrap signal mask was not cleared"));
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        #![forbid(unsafe_code)]

        use super::{OwnerIds, Status};
        use rustix::process::{Gid, Uid};

        #[test]
        fn installation_checks_all_credential_slots_and_capability_sets() {
            let owner = OwnerIds {
                uid: Uid::from_raw(1001),
                gid: Gid::from_raw(1002),
            };
            let mut profile = String::from(
                "Uid:\t1001 1001 1001 1001\nGid:\t1002 1002 1002 1002\nGroups:\nNoNewPrivs:\t1\n",
            );
            let caps = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"];
            for cap in caps {
                use std::fmt::Write as _;
                writeln!(profile, "{cap}:\t0000000000000000").unwrap();
            }
            Status(profile.clone()).check_installation(owner).unwrap();
            for (from, to) in [
                ("1001 1001 1001 1001", "1001 1001 1001 1003"),
                ("1002 1002 1002 1002", "1002 1002 1003 1002"),
                ("Groups:\n", "Groups:\t1002\n"),
                ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            ] {
                assert!(
                    Status(profile.replace(from, to))
                        .check_installation(owner)
                        .is_err()
                );
            }
            let b8 = profile.replace("CapBnd:\t0000000000000000", "CapBnd:\t0000000000000100");
            assert!(Status(b8).check_installation(owner).is_err());
            for cap in caps {
                let altered = profile.replace(
                    &format!("{cap}:\t0000000000000000"),
                    &format!("{cap}:\t0000000000000001"),
                );
                assert!(Status(altered).check_installation(owner).is_err());
            }
        }

        #[test]
        fn signal_profile_refuses_ignored_or_caught_sigchld() {
            let profile = Status(
                "Threads:\t1\nSigIgn:\t0000000000001000\nSigCgt:\t0000000000000440\n".into(),
            );
            profile.check_dispositions().unwrap();
            for (from, to) in [
                ("0000000000001000", "0000000000011000"),
                ("0000000000000440", "0000000000010440"),
                ("Threads:\t1", "Threads:\t2"),
                ("Threads:\t1", "Threads:\t1\nThreads:\t1"),
            ] {
                assert!(
                    Status(profile.0.replace(from, to))
                        .check_dispositions()
                        .is_err()
                );
            }
        }
    }
}

#[cfg(test)]
mod tests;
