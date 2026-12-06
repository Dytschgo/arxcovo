#![forbid(unsafe_code)]

use super::BINDING;
use crate::vm::{
    linux_bootstrap::{
        channel::{BootstrapChannel, ChildChannel, OwnerIds, Session, Wait},
        manifest::{
            Layout, Manifest, ObjectId, QualifierPins,
            native::{object_id, prepare_fixture, verify_fixture_descriptors},
        },
        native::{Status, clear_signal_mask, exchange},
    },
    linux_cgroup_spawn::{
        Access, RemapEntry, RemapPlan, SpawnOutcome, WaitOutcome,
        native::{Child, PreparedExec, spawn_pidfd_only},
    },
    linux_kvm_seccomp::{QUALIFIER_POLICY_SHA256, install_qualifier_filter},
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{Mode, OFlags, open},
    io::fcntl_dupfd_cloexec,
    net::{AddressFamily, SocketAddrUnix, bind, getpeername},
    process::{Pid, Signal, getgid, getpid, getuid, pidfd_send_signal},
};
use std::{
    env,
    ffi::CString,
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::{fs::MetadataExt, net::UnixStream},
    },
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant},
};

const FIXTURE_ENV: &str = "ARX_CGROUP_SPAWN_FIXTURE";
const FIXTURE_TEST: &str = "vm::linux_bootstrap::tests::hosted::bootstrap_fixture";
const BUDGET: Duration = Duration::from_secs(10);
const SUPERVISOR_ENV: &str = "ARX_BOOTSTRAP_PIDFD_SUPERVISOR";
const SUPERVISOR_TEST: &str = "vm::linux_bootstrap::tests::hosted::hosted_original_pidfd_binds_both_held_execs_and_go_is_single_use";

// A held final ELF for hosted tests. It needs neither KVM nor cgroup
// delegation, and enumerates descriptors before touching the remapped stdio.
const FINAL_ELF: &str = r#"
#include <dirent.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
    DIR *dir = opendir("/proc/self/fd");
    if (!dir) return 10;
    unsigned seen = 0;
    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (ent->d_name[0] == '.') continue;
        long fd = strtol(ent->d_name, 0, 10);
        if (fd >= 0 && fd <= 3) seen |= 1U << fd;
        else if (fd != dirfd(dir)) return 11;
    }
    if (closedir(dir) || seen != 15U) return 12;
    struct stat in, out, err, bios;
    if (fstat(0, &in) || fstat(1, &out) || fstat(2, &err) || fstat(3, &bios)) return 13;
    if (!S_ISSOCK(in.st_mode) || in.st_dev != out.st_dev || in.st_ino != out.st_ino ||
        !S_ISFIFO(err.st_mode) || !S_ISREG(bios.st_mode)) return 14;
    char firmware, ack;
    if (read(3, &firmware, 1) != 1 || firmware != 'B') return 15;
    if (write(1, "R", 1) != 1 || read(0, &ack, 1) != 1 || ack != 'Q') return 16;
    return 0;
}
"#;

fn owner() -> OwnerIds {
    OwnerIds {
        uid: getuid(),
        gid: getgid(),
    }
}

fn setup_bundle(image: &Path, bios: &Path) -> ([OwnedFd; 4], UnixStream, io::PipeReader) {
    let (monitor, qmp) = UnixStream::pair().unwrap();
    let (log, stderr) = io::pipe().unwrap();
    (
        [
            File::open(image).unwrap().into(),
            qmp.into(),
            stderr.into(),
            File::open(bios).unwrap().into(),
        ],
        monitor,
        log,
    )
}

fn ids(fds: &[OwnedFd]) -> Vec<ObjectId> {
    fds.iter()
        .map(|fd| object_id(fd.as_fd()).unwrap())
        .collect()
}

fn qualifier_manifest(objects: &[ObjectId]) -> Manifest {
    let &[qemu, qmp, stderr, bios] = objects else {
        panic!("invalid fixture descriptor count")
    };
    Manifest::qualifier(&QualifierPins {
        qemu,
        qmp,
        stderr,
        bios,
    })
    .unwrap()
}

#[test]
fn genuine_manifest_checks_type_access_path_and_identity() {
    let root = tempfile::tempdir().unwrap();
    let bios = root.path().join("bios");
    fs::write(&bios, b"B").unwrap();
    let image = env::current_exe().unwrap();
    let (mut bundle, _monitor, _log) = setup_bundle(&image, &bios);
    let manifest = qualifier_manifest(&ids(&bundle));
    verify_fixture_descriptors(&manifest, &bundle).unwrap();
    let unsealed = bundle
        .iter()
        .map(|fd| fcntl_dupfd_cloexec(fd, 3).unwrap())
        .collect();
    assert!(manifest.hold(unsealed).is_err());
    bundle.swap(0, 3);
    assert!(verify_fixture_descriptors(&manifest, &bundle).is_err());
    bundle.swap(0, 3);
    bundle[3] = OpenOptions::new().write(true).open(&bios).unwrap().into();
    assert_eq!(
        ids(&bundle)[3],
        object_id(File::open(&bios).unwrap().as_fd()).unwrap()
    );
    assert!(verify_fixture_descriptors(&manifest, &bundle).is_err());
    bundle[3] = open(&bios, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap();
    assert!(verify_fixture_descriptors(&manifest, &bundle).is_err());
    let (_observer, wrong_socket, _) = BootstrapChannel::pair().unwrap();
    bundle[1] = wrong_socket;
    bundle[3] = File::open(&bios).unwrap().into();
    let same_objects = qualifier_manifest(&ids(&bundle));
    assert!(verify_fixture_descriptors(&same_objects, &bundle).is_err());

    let named = root.path().join("qmp.sock");
    for address in [
        SocketAddrUnix::new_abstract_name(b"").unwrap(),
        SocketAddrUnix::new(&named).unwrap(),
    ] {
        let (peer, qmp) = UnixStream::pair().unwrap();
        bind(&peer, &address).unwrap();
        bundle[1] = qmp.into();
        let manifest = qualifier_manifest(&ids(&bundle));
        assert!(verify_fixture_descriptors(&manifest, &bundle).is_err());
    }
}

fn fixture_bootstrap(
    channel: &OwnedFd,
    child_cookie: u64,
    objects: &[ObjectId],
    refuse: bool,
) -> PreparedExec {
    let mut fixture_env = format!(
        "{FIXTURE_ENV}={},{child_cookie},{refuse}",
        getpid().as_raw_nonzero()
    );
    for object in objects {
        write!(
            fixture_env,
            ",{},{},{}",
            object.device, object.inode, object.mount
        )
        .unwrap();
    }
    let args = [
        "arxd-bootstrap-fixture",
        "--exact",
        FIXTURE_TEST,
        "--test-threads=1",
    ]
    .map(|arg| CString::new(arg).unwrap())
    .into();
    let env = vec![CString::new(fixture_env).unwrap()];
    let sink = File::options().write(true).open("/dev/null").unwrap();
    let plan = RemapPlan::new(&[
        RemapEntry {
            destination: 0,
            access: Access::ReadWrite,
        },
        RemapEntry {
            destination: 1,
            access: Access::Write,
        },
        RemapEntry {
            destination: 2,
            access: Access::Write,
        },
    ])
    .unwrap();
    let bootstrap = File::open(env::current_exe().unwrap()).unwrap();
    PreparedExec::new(
        bootstrap.as_fd(),
        args,
        env,
        &plan,
        &[channel.as_fd(), sink.as_fd(), sink.as_fd()],
    )
    .unwrap()
}

#[test]
fn bootstrap_fixture() {
    let Ok(config) = env::var(FIXTURE_ENV) else {
        return;
    };
    let fields: Vec<_> = config.split(',').collect();
    let [parent, child_cookie, refuse, objects @ ..] = fields.as_slice() else {
        panic!("invalid fixture configuration")
    };
    let objects: Vec<_> = objects
        .chunks_exact(3)
        .map(|triple| ObjectId {
            device: triple[0].parse().unwrap(),
            inode: triple[1].parse().unwrap(),
            mount: triple[2].parse().unwrap(),
        })
        .collect();
    let parent = Pid::from_raw(parent.parse().unwrap()).unwrap();
    let refuse: bool = refuse.parse().unwrap();
    let manifest = qualifier_manifest(&objects);
    let session = Session::new(manifest.layout(), BINDING).unwrap();
    let wait = Wait::new(Instant::now() + BUDGET, &|| false);
    let before = Status::read().unwrap();
    assert_ne!(before.mask("SigBlk").unwrap(), 0);
    // Libtest runs this entry on a worker even with --test-threads=1.
    // Exercise the actual inherited mask and clearing on the live thread.
    clear_signal_mask().unwrap();
    assert_eq!(Status::read().unwrap().mask("SigBlk").unwrap(), 0);
    let stdin = io::stdin();
    // Ensure that Setup is queued and the actor is already autobound when the
    // re-execed child validates fd 0. Poll without consuming the record.
    let mut readable = [PollFd::new(&stdin, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: BUDGET.as_secs().try_into().unwrap(),
        tv_nsec: 0,
    };
    assert_eq!(poll(&mut readable, Some(&timeout)).unwrap(), 1);
    assert!(readable[0].revents().contains(PollFlags::IN));
    let actor_address = getpeername(&stdin).unwrap().unwrap();
    assert_eq!(actor_address.address_family(), AddressFamily::UNIX);
    assert_eq!(
        actor_address.addr_len() as usize,
        size_of::<libc::sa_family_t>() + 6
    );
    assert!(
        SocketAddrUnix::try_from(actor_address)
            .unwrap()
            .abstract_name()
            .is_some_and(|name| name.len() == 5)
    );
    let channel = ChildChannel::inherit(
        stdin.as_fd(),
        child_cookie.parse().unwrap(),
        session,
        parent,
        owner(),
        &wait,
    )
    .unwrap();
    let outcome = exchange(channel, &wait, |fds| {
        verify_fixture_descriptors(&manifest, &fds)?;
        let exec = prepare_fixture(
            Layout::Qualifier,
            &fds,
            vec![c"arx-final-fixture".to_owned()],
            vec![],
        )?;
        Ok((exec, install_qualifier_filter()?))
    });
    match outcome {
        Ok(exec) if !refuse => exec.exec(),
        Err(error) if refuse => assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof),
        result => panic!("unexpected fixture transition: {result:?}"),
    }
}

struct Reaper(Child);

impl Reaper {
    fn finish(&mut self) -> WaitOutcome {
        let until = Instant::now() + BUDGET;
        loop {
            let result = self.0.wait(until).unwrap();
            if result != WaitOutcome::Pending || Instant::now() >= until {
                return result;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Reaper {
    fn drop(&mut self) {
        let until = Instant::now() + Duration::from_secs(1);
        if self
            .0
            .wait(until)
            .is_ok_and(|result| result == WaitOutcome::Pending)
        {
            let _ = pidfd_send_signal(self.0.pidfd(), Signal::KILL);
            while Instant::now() < until
                && self
                    .0
                    .wait(until)
                    .is_ok_and(|result| result == WaitOutcome::Pending)
            {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

#[test]
fn hosted_original_pidfd_binds_both_held_execs_and_go_is_single_use() {
    if env::var_os(SUPERVISOR_ENV).is_none() {
        // The clone primitive requires sole SIGCHLD custody. Other arxd tests
        // may register a process-wide handler in the main libtest process.
        let outcome = Command::new(env::current_exe().unwrap())
            .args(["--exact", SUPERVISOR_TEST, "--nocapture"])
            .env(SUPERVISOR_ENV, "1")
            .output()
            .unwrap();
        assert!(
            outcome.status.success(),
            "bootstrap supervisor failed\n{}\n{}",
            String::from_utf8_lossy(&outcome.stdout),
            String::from_utf8_lossy(&outcome.stderr)
        );
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("final.c");
    let final_image = root.path().join("final");
    let bios = root.path().join("bios");
    fs::write(&source, FINAL_ELF).unwrap();
    fs::write(&bios, b"B").unwrap();
    assert!(
        Command::new("cc")
            .arg(source)
            .arg("-o")
            .arg(&final_image)
            .status()
            .unwrap()
            .success()
    );
    let file = fs::metadata(&final_image).unwrap();
    for refuse in [true, false] {
        let (bundle, mut monitor, _log) = setup_bundle(&final_image, &bios);
        monitor.set_read_timeout(Some(BUDGET)).unwrap();
        monitor.set_write_timeout(Some(BUDGET)).unwrap();
        let (actor, child_socket, child_cookie) = BootstrapChannel::pair().unwrap();
        let first_exec = fixture_bootstrap(&child_socket, child_cookie, &ids(&bundle), refuse);
        let mut child = match spawn_pidfd_only(&first_exec, BINDING.attempt) {
            SpawnOutcome::Created(child) => Reaper(child),
            SpawnOutcome::Unknown(outcome) => {
                if let Some(pidfd) = &outcome.pidfd {
                    let _ = pidfd_send_signal(pidfd, Signal::KILL);
                }
                panic!("ambiguous hosted clone3: {:?}", outcome.error);
            }
            SpawnOutcome::NeverCreated { error, .. } => {
                panic!("hosted clone3 unavailable: {error}")
            }
        };
        drop(first_exec);
        drop(child_socket);
        let original_pidfd = fcntl_dupfd_cloexec(child.0.pidfd(), 3).unwrap();
        let pid = child.0.pid().as_raw_nonzero();
        let deadline = Instant::now() + BUDGET;
        let wait = Wait::new(deadline, &|| false);
        let session = Session::new(Layout::Qualifier, BINDING).unwrap();
        let expected_policy = crate::vm::linux_bootstrap::wire::ready_policy(BINDING.role);
        assert_eq!(expected_policy, QUALIFIER_POLICY_SHA256);
        let awaiting = actor
            .send_setup(
                session,
                &child.0,
                owner(),
                &bundle.each_ref().map(AsFd::as_fd),
                &wait,
            )
            .unwrap();
        let go = awaiting.receive_ready(&wait).unwrap();
        if refuse {
            let cutoff = Wait::new(deadline, &|| true);
            assert_eq!(
                go.send_go(&cutoff, || Ok(())).unwrap_err().kind(),
                io::ErrorKind::Interrupted
            );
        } else {
            go.send_go(&wait, || Ok(())).unwrap();
            let mut marker = [0];
            monitor.read_exact(&mut marker).unwrap();
            assert_eq!(marker, *b"R");
            let exec = fs::metadata(format!("/proc/{pid}/exe")).unwrap();
            assert_eq!((exec.dev(), exec.ino()), (file.dev(), file.ino()));
            assert_eq!(
                rustix::fs::fstat(&original_pidfd).unwrap().st_ino,
                rustix::fs::fstat(child.0.pidfd()).unwrap().st_ino
            );
            monitor.write_all(b"Q").unwrap();
        }
        assert_eq!(child.finish(), WaitOutcome::Exited(0));
        assert_eq!(
            child.0.wait(Instant::now()).unwrap(),
            WaitOutcome::Exited(0)
        );
    }
}
