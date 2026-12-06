use super::{Access, CloneArgs, RemapEntry, RemapPlan, SPAWN_FLAGS};
use std::mem::{align_of, offset_of, size_of};

const STDIO: [RemapEntry; 3] = [
    RemapEntry {
        destination: 0,
        access: Access::Read,
    },
    RemapEntry {
        destination: 1,
        access: Access::Write,
    },
    RemapEntry {
        destination: 2,
        access: Access::Write,
    },
];

#[test]
fn clone3_v2_layout_and_flags_are_portable() {
    let offsets = [
        offset_of!(CloneArgs, flags),
        offset_of!(CloneArgs, pidfd),
        offset_of!(CloneArgs, child_tid),
        offset_of!(CloneArgs, parent_tid),
        offset_of!(CloneArgs, exit_signal),
        offset_of!(CloneArgs, stack),
        offset_of!(CloneArgs, stack_size),
        offset_of!(CloneArgs, tls),
        offset_of!(CloneArgs, set_tid),
        offset_of!(CloneArgs, set_tid_size),
        offset_of!(CloneArgs, cgroup),
    ];
    assert_eq!(offsets, [0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80]);
    assert_eq!((size_of::<CloneArgs>(), align_of::<CloneArgs>()), (88, 8));
    assert_eq!(SPAWN_FLAGS, 0x0000_0002_0000_1000);
    assert_eq!(SPAWN_FLAGS & 0xff, 0);
}

#[test]
fn remap_plan_rejects_ambiguous_or_implicit_descriptors() {
    let [stdin, stdout, stderr] = STDIO;
    assert_eq!(
        RemapPlan::new(&[stderr, stdin, stdout])
            .unwrap()
            .source_floor,
        3
    );
    assert!(RemapPlan::new(&[stdin, stdout]).is_err());
    assert!(RemapPlan::new(&[stdin, stdout, stderr, stdout]).is_err());
    assert!(
        RemapPlan::new(&[
            RemapEntry {
                access: Access::Write,
                ..stdin
            },
            stdout,
            stderr
        ])
        .is_err()
    );
    assert!(
        RemapPlan::new(&[
            stdin,
            RemapEntry {
                access: Access::Read,
                ..stdout
            },
            stderr
        ])
        .is_err()
    );
    for destination in [-1, 1024] {
        assert!(
            RemapPlan::new(&[
                stdin,
                stdout,
                stderr,
                RemapEntry {
                    destination,
                    access: Access::ReadWrite
                }
            ])
            .is_err()
        );
    }
    let max = RemapEntry {
        destination: 1023,
        access: Access::ReadWrite,
    };
    assert_eq!(
        RemapPlan::new(&[stdin, stdout, stderr, max])
            .unwrap()
            .source_floor,
        1024
    );
    assert!(RemapPlan::new(&[max; 65]).is_err());
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
mod hosted {
    use super::super::{
        SpawnOutcome, WaitOutcome,
        native::{
            CgroupLeaf, Child, FIXTURE_ENV, PreparedExec, UncertainSpawn, spawn, spawn_pidfd_only,
        },
    };
    use super::{Access, RemapEntry, RemapPlan, STDIO};
    use crate::vm::linux_kvm_seccomp::{QUALIFIER_POLICY_SHA256, install_qualifier_filter};
    use rustix::{
        fs::{self as rfs, AtFlags, CWD, Mode, OFlags, ResolveFlags, openat},
        io::{Errno, FdFlags, fcntl_dupfd_cloexec, fcntl_getfd, fcntl_setfd},
        process::{Signal, WaitId, WaitIdOptions, pidfd_send_signal, waitid},
    };
    use std::{
        env,
        ffi::{CStr, CString},
        fs::{self, File, OpenOptions},
        io::{self, Read, Write},
        os::{
            fd::{AsFd, AsRawFd, BorrowedFd},
            unix::{
                ffi::OsStrExt,
                fs::{MetadataExt, PermissionsExt},
                net::{UnixListener, UnixStream},
            },
        },
        path::{Path, PathBuf},
        process::Command,
        thread,
        time::{Duration, Instant},
    };

    const SUPERVISOR_TEST: &str =
        "vm::linux_cgroup_spawn::tests::hosted::kernel_custody_and_held_exec";
    const BOOTSTRAP_TEST: &str = "vm::linux_cgroup_spawn::tests::hosted::bootstrap_fixture";
    const SUPERVISOR_ENV: &str = "ARX_CGROUP_SPAWN_SUPERVISOR";
    const DELEGATION_ENV: &str = "ARX_CGROUP_SPAWN_TEST_DELEGATION";
    const ATTEMPT: [u8; 16] = [42; 16];
    const BUDGET: Duration = Duration::from_secs(10);
    const STEP: Duration = Duration::from_millis(5);
    const WAIT: WaitIdOptions = WaitIdOptions::EXITED.union(WaitIdOptions::NOHANG);

    // The fixture uses an invalid FD and never opens KVM. It inspects its own
    // descriptor table before reading or writing the three supplied stdio FDs.
    const PROBE: &str = r#"
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(int argc, char **argv) {
    sigset_t mask;
    if (argc != 2 || sigemptyset(&mask) != 0 || sigprocmask(SIG_SETMASK, &mask, NULL) != 0) {
        return 10;
    }
    DIR *fds = opendir("/proc/self/fd");
    if (fds == NULL) return 11;
    int dir_fd = dirfd(fds);
    int seen = 0;
    struct dirent *entry;
    while ((entry = readdir(fds)) != NULL) {
        if (entry->d_name[0] == '.') continue;
        long fd = strtol(entry->d_name, NULL, 10);
        if (fd >= 0 && fd <= 3) seen |= 1 << fd;
        else if (fd != dir_fd) return 12;
    }
    if (closedir(fds) != 0 || seen != 15) return 13;

    char input[2];
    if (read(STDIN_FILENO, input, sizeof(input)) != 2 || memcmp(input, "in", 2) != 0 ||
        write(STDOUT_FILENO, "probe stdout\n", 13) != 13 ||
        write(STDERR_FILENO, "probe stderr\n", 13) != 13 || write(3, "probe\n", 6) != 6) {
        return 14;
    }
    char go;
    if (read(3, &go, 1) != 1 || go != 'G') return 15;
    if (prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) != 0) return 19;
    if (ioctl(-1, 0xae80UL, (void *)0) != -1 || errno != EBADF) return 16;
    return strcmp(argv[1], "guest") == 0 ? 0 : 17;
}
"#;

    fn files(root: &Path) -> [File; 3] {
        [
            File::open(root.join("stdin")).unwrap(),
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(root.join("stdout"))
                .unwrap(),
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(root.join("stderr"))
                .unwrap(),
        ]
    }

    #[test]
    fn bootstrap_fixture() {
        let Some(root) = env::var_os(FIXTURE_ENV).map(PathBuf::from) else {
            return;
        };
        let sentinels = fs::read_to_string(root.join("sentinels")).unwrap();
        for fd in sentinels.lines() {
            let error = fs::read_link(format!("/proc/self/fd/{fd}")).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
        }
        let mut gate = UnixStream::connect(root.join("gate")).unwrap();
        gate.set_read_timeout(Some(BUDGET)).unwrap();
        gate.write_all(b"boot\n").unwrap();
        let mut go = [0];
        if gate.read_exact(&mut go).is_err() || go != [b'G'] {
            std::process::exit(18);
        }
        let mode = fs::read(root.join("mode")).unwrap();
        let image = File::open(root.join("probe")).unwrap();
        let [stdin, stdout, stderr] = files(&root);
        let [input, output, error] = STDIO;
        let plan = RemapPlan::new(&[
            input,
            output,
            error,
            RemapEntry {
                destination: 3,
                access: Access::ReadWrite,
            },
        ])
        .unwrap();
        let args = vec![c"probe".to_owned(), CString::new(mode.clone()).unwrap()];
        let exec = PreparedExec::new(
            image.as_fd(),
            args,
            vec![],
            &plan,
            &[stdin.as_fd(), stdout.as_fd(), stderr.as_fd(), gate.as_fd()],
        )
        .unwrap();
        if mode == b"qualifier" {
            assert_eq!(install_qualifier_filter().unwrap(), QUALIFIER_POLICY_SHA256);
        }
        exec.exec();
    }

    #[test]
    fn kernel_custody_and_held_exec() {
        if env::var_os(SUPERVISOR_ENV).is_some() {
            supervisor();
            return;
        }
        let output = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                SUPERVISOR_TEST,
                "--nocapture",
                "--test-threads=1",
            ])
            .env(SUPERVISOR_ENV, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "isolated supervisor failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
    }

    fn supervisor() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        fs::write(root.join("stdin"), b"in").unwrap();
        fs::write(root.join("probe.c"), PROBE).unwrap();
        let build = Command::new("cc")
            .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-o"])
            .arg(root.join("probe"))
            .arg(root.join("probe.c"))
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "probe compilation: {}",
            String::from_utf8_lossy(&build.stderr)
        );

        validate_descriptors_and_environment(root);
        failed_held_exec(root, false);
        failed_held_exec(root, true);
        let null = File::open("/dev/null").unwrap();
        let sentinels = [256, 700].map(|min| {
            let fd = fcntl_dupfd_cloexec(&null, min).unwrap();
            fcntl_setfd(&fd, FdFlags::empty()).unwrap();
            fd
        });
        let [first, second] = sentinels.each_ref().map(AsRawFd::as_raw_fd);
        fs::write(root.join("sentinels"), format!("{first}\n{second}\n")).unwrap();
        let listener = UnixListener::bind(root.join("gate")).unwrap();
        listener.set_nonblocking(true).unwrap();
        run_gated(root, &listener, c"guest", None);
        run_gated(root, &listener, c"qualifier", None);
        assert!(
            sentinels
                .iter()
                .all(|fd| !fcntl_getfd(fd).unwrap().contains(FdFlags::CLOEXEC))
        );

        if let Some(parent) = env::var_os(DELEGATION_ENV) {
            let leaf = TestLeaf::new(Path::new(&parent), root.file_name().unwrap());
            let held = CgroupLeaf::new(leaf.directory.try_clone().unwrap().into()).unwrap();
            run_gated(root, &listener, c"guest", Some((&leaf, &held)));
            leaf.verify_empty();
            leaf.remove_and_refuse(root, &held);
        } else {
            eprintln!(
                "Delegated cgroup placement is unverified on real hardware ({DELEGATION_ENV} unset)"
            );
        }
    }

    fn validate_descriptors_and_environment(root: &Path) {
        let [stdin, stdout, stderr] = files(root);
        let plan = RemapPlan::new(&STDIO).unwrap();
        let sources = [stdin.as_fd(), stdout.as_fd(), stderr.as_fd()];
        let image = File::open(root.join("probe")).unwrap();
        for envp in [
            vec![c"LD_PRELOAD=foreign.so".to_owned()],
            vec![c"LANG=C".to_owned(); 2],
        ] {
            assert!(
                PreparedExec::new(
                    image.as_fd(),
                    vec![c"probe".to_owned()],
                    envp,
                    &plan,
                    &sources
                )
                .is_err()
            );
        }
        assert!(
            PreparedExec::new(
                image.as_fd(),
                vec![c"probe".to_owned()],
                vec![],
                &plan,
                &[stdin.as_fd(); 3]
            )
            .is_err()
        );
        assert!(CgroupLeaf::new(File::open(root).unwrap().into()).is_err());
    }

    #[test]
    fn remap_rejects_read_write_sources_for_one_direction_roles() {
        let image = File::open(env::current_exe().unwrap()).unwrap();
        let read = File::open("/dev/null").unwrap();
        let write = OpenOptions::new().write(true).open("/dev/null").unwrap();
        let read_write = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .unwrap();
        let plan = RemapPlan::new(&STDIO).unwrap();
        let prepare = |sources: &[BorrowedFd<'_>]| {
            PreparedExec::new(
                image.as_fd(),
                vec![c"probe".to_owned()],
                vec![],
                &plan,
                sources,
            )
        };

        let [input, output, error] = [read.as_fd(), write.as_fd(), write.as_fd()];
        assert!(prepare(&[input, output, error]).is_ok());
        assert_eq!(
            prepare(&[read_write.as_fd(), output, error])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput,
        );
        assert_eq!(
            prepare(&[input, read_write.as_fd(), error])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput,
        );
    }

    fn prepared(root: &Path, image: &File, args: Vec<CString>, envp: Vec<CString>) -> PreparedExec {
        let [stdin, stdout, stderr] = files(root);
        PreparedExec::new(
            image.as_fd(),
            args,
            envp,
            &RemapPlan::new(&STDIO).unwrap(),
            &[stdin.as_fd(), stdout.as_fd(), stderr.as_fd()],
        )
        .unwrap()
    }

    fn failed_held_exec(root: &Path, competing_waiter: bool) {
        let invalid_image = root.join("invalid-elf");
        fs::write(&invalid_image, b"invalid executable image").unwrap();
        fs::set_permissions(&invalid_image, fs::Permissions::from_mode(0o700)).unwrap();
        let exec = prepared(
            root,
            &File::open(invalid_image).unwrap(),
            vec![c"bad".to_owned()],
            vec![],
        );
        let mut child = created(spawn_pidfd_only(&exec, ATTEMPT));
        if competing_waiter {
            let until = Instant::now() + BUDGET;
            loop {
                if let Some(status) = waitid(WaitId::PidFd(child.0.pidfd()), WAIT).unwrap() {
                    assert_eq!(status.exit_status(), Some(127));
                    break;
                }
                assert!(Instant::now() < until, "competing waiter timed out");
                thread::sleep(STEP);
            }
            assert_eq!(child.finish(), WaitOutcome::LostCustody);
        } else {
            assert_eq!(child.finish(), WaitOutcome::Exited(127));
        }
    }

    fn created(result: SpawnOutcome<Child, UncertainSpawn>) -> ChildGuard {
        match result {
            SpawnOutcome::Created(child) => ChildGuard(child),
            other => panic!(
                "expected clone3 custody, got {other:?}; the host must permit clone3, including CLONE_PIDFD"
            ),
        }
    }

    struct ChildGuard(Child);

    impl ChildGuard {
        fn finish(&mut self) -> WaitOutcome {
            let until = Instant::now() + BUDGET;
            loop {
                let status = self.0.wait(until).unwrap();
                if status != WaitOutcome::Pending {
                    return status;
                }
                assert!(Instant::now() < until, "child wait timed out");
                thread::sleep(STEP);
            }
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = pidfd_send_signal(self.0.pidfd(), Signal::KILL);
            let until = Instant::now() + BUDGET;
            while Instant::now() < until && matches!(self.0.wait(until), Ok(WaitOutcome::Pending)) {
                thread::sleep(STEP);
            }
        }
    }

    fn accept(listener: &UnixListener) -> UnixStream {
        let until = Instant::now() + BUDGET;
        loop {
            match listener.accept() {
                Ok((stream, _)) => return stream,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < until =>
                {
                    thread::sleep(STEP);
                }
                Err(error) => panic!("bootstrap did not connect to the fixture: {error}"),
            }
        }
    }

    fn run_gated(
        root: &Path,
        listener: &UnixListener,
        mode: &CStr,
        leaf: Option<(&TestLeaf, &CgroupLeaf)>,
    ) {
        fs::write(root.join("mode"), mode.to_bytes()).unwrap();
        fs::write(root.join("stdout"), b"").unwrap();
        fs::write(root.join("stderr"), b"").unwrap();
        let current = env::current_exe().unwrap();
        let env =
            CString::new([FIXTURE_ENV.as_bytes(), b"=", root.as_os_str().as_bytes()].concat())
                .unwrap();
        let exec = prepared(
            root,
            &File::open(&current).unwrap(),
            vec![
                c"bootstrap".to_owned(),
                c"--exact".to_owned(),
                CString::new(BOOTSTRAP_TEST).unwrap(),
                c"--test-threads=1".to_owned(),
                c"--nocapture".to_owned(),
            ],
            vec![env],
        );

        let parent_mask = signal_mask();
        let mut child = created(match leaf {
            Some((_, held)) => spawn(held, &exec, ATTEMPT),
            None => spawn_pidfd_only(&exec, ATTEMPT),
        });
        assert_eq!(signal_mask(), parent_mask);
        assert_eq!(child.0.attempt(), ATTEMPT);
        let pid = child.0.pid().as_raw_nonzero().get();
        assert_ne!(u32::try_from(pid).unwrap(), std::process::id());
        let birth = birth_stamp(pid);
        assert!(
            fcntl_getfd(child.0.pidfd())
                .unwrap()
                .contains(FdFlags::CLOEXEC)
        );
        let pidfdinfo = PathBuf::from(format!("/proc/self/fdinfo/{}", child.0.pidfd().as_raw_fd()));
        let held_identity = fs::read_to_string(&pidfdinfo).unwrap();
        assert!(
            held_identity
                .lines()
                .any(|line| line == format!("Pid:\t{pid}"))
        );

        let mut gate = accept(listener);
        gate.set_read_timeout(Some(BUDGET)).unwrap();
        let mut boot = [0; 5];
        gate.read_exact(&mut boot).unwrap();
        assert_eq!(&boot, b"boot\n");
        assert_eq!(birth_stamp(pid), birth);
        assert_eq!(
            image_key(&PathBuf::from(format!("/proc/{pid}/exe"))),
            image_key(&current)
        );
        if let Some((leaf, _)) = leaf {
            leaf.verify_birth(pid);
        }
        assert_eq!(
            child.0.wait(Instant::now() + BUDGET).unwrap(),
            WaitOutcome::Pending
        );
        gate.write_all(b"G").unwrap();

        let mut probe = [0; 6];
        gate.read_exact(&mut probe).unwrap();
        assert_eq!(&probe, b"probe\n");
        assert_eq!(birth_stamp(pid), birth);
        assert_eq!(fs::read_to_string(pidfdinfo).unwrap(), held_identity);
        assert_eq!(
            image_key(&PathBuf::from(format!("/proc/{pid}/exe"))),
            image_key(&root.join("probe"))
        );
        assert!(
            fs::read(root.join("stdout"))
                .unwrap()
                .ends_with(b"probe stdout\n")
        );
        assert_eq!(fs::read(root.join("stderr")).unwrap(), b"probe stderr\n");
        gate.write_all(b"G").unwrap();

        let expected = if mode == c"guest" {
            WaitOutcome::Exited(0)
        } else {
            WaitOutcome::Killed(libc::SIGSYS)
        };
        assert_eq!(child.finish(), expected, "held exec {mode:?}");
        assert_eq!(
            waitid(WaitId::PidFd(child.0.pidfd()), WAIT).unwrap_err(),
            Errno::CHILD
        );
        assert_eq!(child.0.wait(Instant::now()).unwrap(), expected);
    }

    fn image_key(path: &Path) -> (u64, u64) {
        let meta = fs::metadata(path).unwrap();
        (meta.dev(), meta.ino())
    }

    fn birth_stamp(pid: i32) -> u64 {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        stat.rsplit_once(')')
            .unwrap()
            .1
            .split_ascii_whitespace()
            .nth(19)
            .unwrap()
            .parse()
            .unwrap()
    }

    fn signal_mask() -> String {
        let status = fs::read_to_string("/proc/thread-self/status").unwrap();
        status
            .lines()
            .find(|line| line.starts_with("SigBlk:"))
            .unwrap()
            .to_owned()
    }

    struct TestLeaf {
        parent: File,
        name: std::ffi::OsString,
        directory: File,
    }

    impl TestLeaf {
        fn new(parent: &Path, suffix: &std::ffi::OsStr) -> Self {
            let mut name = std::ffi::OsString::from("arx-spawn-");
            name.push(suffix);
            assert!(parent.is_absolute());
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
            let parent = File::from(
                rfs::openat2(CWD, parent, flags, Mode::empty(), ResolveFlags::NO_SYMLINKS).unwrap(),
            );
            assert_eq!(
                rfs::fstatfs(&parent).unwrap().f_type,
                libc::CGROUP2_SUPER_MAGIC
            );
            rfs::mkdirat(&parent, &name, Mode::RWXU).unwrap();
            let directory = match openat(&parent, &name, flags, Mode::empty()) {
                Ok(fd) => File::from(fd),
                Err(error) => panic!("could not hold the new test cgroup {name:?}: {error}"),
            };
            Self {
                parent,
                name,
                directory,
            }
        }

        fn read_control(&self, name: &CStr) -> String {
            let fd = openat(
                &self.directory,
                name,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .unwrap();
            let mut value = String::new();
            File::from(fd)
                .take(4096)
                .read_to_string(&mut value)
                .unwrap();
            value
        }

        fn verify_birth(&self, pid: i32) {
            assert_eq!(self.read_control(c"cgroup.procs").trim(), pid.to_string());
            assert!(self.still_named());
        }

        fn still_named(&self) -> bool {
            let Ok(named) = rfs::statat(&self.parent, &self.name, AtFlags::SYMLINK_NOFOLLOW) else {
                return false;
            };
            self.directory
                .metadata()
                .is_ok_and(|held| (held.dev(), held.ino()) == (named.st_dev, named.st_ino))
        }

        fn verify_empty(&self) {
            assert!(self.read_control(c"cgroup.procs").is_empty());
            assert!(
                self.read_control(c"cgroup.events")
                    .lines()
                    .any(|line| line == "populated 0")
            );
        }

        fn remove_and_refuse(&self, root: &Path, held: &CgroupLeaf) {
            assert!(self.still_named());
            rfs::unlinkat(&self.parent, &self.name, AtFlags::REMOVEDIR).unwrap();
            let image = File::open(root.join("probe")).unwrap();
            let exec = prepared(root, &image, vec![c"probe".to_owned()], vec![]);
            let mask = signal_mask();
            let mut result = spawn(held, &exec, ATTEMPT);
            assert_eq!(signal_mask(), mask);
            assert!(
                matches!(
                    result,
                    SpawnOutcome::NeverCreated {
                        mask_restore_error: None,
                        ..
                    }
                ),
                "removed leaf: {result:?}"
            );
            assert_eq!(
                result.wait(Instant::now()).unwrap(),
                WaitOutcome::NeverCreated
            );
        }
    }

    impl Drop for TestLeaf {
        fn drop(&mut self) {
            if self.still_named() {
                let _ = rfs::unlinkat(&self.parent, &self.name, AtFlags::REMOVEDIR);
            }
        }
    }
}
