#![forbid(unsafe_code)]

use super::*;
use crate::vm::{
    linux_cgroup_spawn::native::spawn_pidfd_only,
    linux_test_admission::{Refusal, Result as AdmissionResult, owner_custody::ScopeIdentity},
};
use rustix::process::{PidfdFlags, WaitId, WaitIdOptions, getpid, pidfd_open, waitid};
use std::{fs::OpenOptions, thread};

struct AbsentProvider;

impl ControlFence for AbsentProvider {
    type Permit<'a> = ();
    fn permit(&self) -> AdmissionResult<()> {
        Err(Refusal::Binding)
    }
}

impl ScopeWitness for AbsentProvider {
    fn enrollment(&self) -> AdmissionResult<ScopeIdentity> {
        Err(Refusal::Binding)
    }
    fn observe_invocations(&self) -> AdmissionResult<ScopeIdentity> {
        Err(Refusal::Binding)
    }
}

impl InstalledQualifier for AbsentProvider {
    fn journal_scope(&self) -> Result<Scope, Error> {
        Err(Error::Invalid)
    }
    fn journal_directory(&self, _: &File) -> Result<(), Error> {
        Err(Error::Invalid)
    }
    fn resources(&self, _: &str, _: &Hierarchy) -> Result<Resources, Error> {
        Err(Error::Invalid)
    }
    fn assets(&self, _: &Plan) -> Result<AssetEnrollment<'_>, Error> {
        Err(Error::Invalid)
    }
    fn stage_bootstrap(&self, _: Enrollment) -> Result<(), Error> {
        Err(Error::Invalid)
    }
    fn arm_watchdog(&self, _: WorkerBinding, _: &File, _: Instant) -> Result<(), Error> {
        Err(Error::Invalid)
    }
    fn observe_workload(&self, _: &Birth) -> Result<Option<WorkloadSample>, Error> {
        Err(Error::Invalid)
    }
    fn termination_isolated(&self, _: &Birth) -> bool {
        false
    }
    fn reconcile_anchors(&self, _: &Scope, _: &Plan) -> Result<(), Error> {
        Err(Error::Invalid)
    }
    fn release_anchors(&self, _: &Scope, _: &Plan) -> Result<(), Error> {
        Err(Error::Invalid)
    }
}

fn host(runtime: &Handle, root: &Path) -> NativeQualifierHost<AbsentProvider> {
    NativeQualifierHost::new(
        AbsentProvider,
        File::open(root).unwrap(),
        File::open("/proc").unwrap(),
        File::open(root).unwrap(),
        OpenOptions::new().write(true).open("/dev/null").unwrap(),
        runtime.clone(),
    )
    .unwrap()
}

#[tokio::test]
async fn absent_installed_writer_prevents_open_and_unknown_custody_keeps_pidfd() {
    let directory = tempfile::tempdir().unwrap();
    let mut host = host(&Handle::current(), directory.path());
    assert_eq!(host.verify_storage(directory.path()), Err(Error::Storage));
    assert_eq!(host.attest_scope(), Err(Error::Stale));
    let attempt = AttemptId([4; 16]);
    let unknown = UncertainSpawn {
        attempt: attempt.0,
        reported_pid: 0,
        pidfd: Some(pidfd_open(getpid(), PidfdFlags::empty()).unwrap()),
        error: io::Error::other("uncertain spawn fixture"),
    };
    assert!(matches!(
        host.record_spawn(
            SpawnOutcome::Unknown(unknown),
            attempt,
            |_, _| unreachable!()
        ),
        Spawn::Unknown
    ));
    host.close_channels(
        WorkerBinding {
            attempt,
            generation: 1,
            challenge: [1; 16],
        },
        None,
    );
    let Process::Unknown(unknown) = &host.process else {
        panic!("uncertainty lost");
    };
    assert_eq!(unknown.attempt, attempt.0);
    assert!(rustix::io::fcntl_getfd(unknown.pidfd.as_ref().unwrap()).is_ok());
    assert!(matches!(host.try_reap(&attempt), Wait::Unavailable));
    assert!(!host.prove_no_spawn(attempt));
}

fn terminating_child(attempt: AttemptId) -> Option<Child> {
    let image = File::open("/bin/true").unwrap();
    let input = File::open("/dev/null").unwrap();
    let output = OpenOptions::new().write(true).open("/dev/null").unwrap();
    let remap = RemapPlan::new(&[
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
    ])
    .unwrap();
    let exec = PreparedExec::new(
        image.as_fd(),
        vec![c"true".to_owned()],
        Vec::new(),
        &remap,
        &[input.as_fd(), output.as_fd(), output.as_fd()],
    )
    .unwrap();
    match spawn_pidfd_only(&exec, attempt.0) {
        SpawnOutcome::Created(child) => Some(child),
        SpawnOutcome::NeverCreated {
            error,
            mask_restore_error: None,
        } if matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => {
            eprintln!("clone3 hosting unavailable for qualifier wait fixture");
            None
        }
        other => panic!("qualifier test spawn failed: {other:?}"),
    }
}

fn test_key(child: &Child) -> ProcessKey {
    ProcessKey {
        attempt: AttemptId(child.attempt()),
        boot: [1; 16],
        pid_namespace: 1,
        pid: pid_u32(child.pid()).unwrap(),
        start_ticks: 1,
        leaf: crate::vm::linux_kvm_worker::DirectoryKey {
            mount: 1,
            device: 1,
            inode: 2,
        },
    }
}

#[test]
fn consuming_wait_is_cached_and_unreceipted_echild_stays_unavailable() {
    let Some(mut child) = terminating_child(AttemptId([2; 16])) else {
        return;
    };
    let key = test_key(&child);
    let mut cached = None;
    let until = HostInstant::now() + Duration::from_secs(3);
    loop {
        match reap_child(&mut child, key, &mut cached) {
            Wait::Consumed(reap) => {
                assert_eq!(reap.status, 0);
                assert_eq!(reap.process, key);
                break;
            }
            Wait::Pending if HostInstant::now() < until => thread::yield_now(),
            _ => panic!("no wait receipt for original pidfd"),
        }
    }
    assert_eq!(
        waitid(
            WaitId::PidFd(child.pidfd()),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG
        )
        .unwrap_err(),
        Errno::CHILD
    );
    assert!(
        matches!(reap_child(&mut child, key, &mut cached), Wait::Consumed(reap) if Some(reap) == cached)
    );

    let mut child = terminating_child(AttemptId([3; 16])).unwrap();
    let key = test_key(&child);
    let until = HostInstant::now() + Duration::from_secs(3);
    while waitid(
        WaitId::PidFd(child.pidfd()),
        WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
    )
    .unwrap()
    .is_none()
    {
        assert!(HostInstant::now() < until);
        thread::yield_now();
    }
    let mut missing = None;
    assert!(matches!(
        reap_child(&mut child, key, &mut missing),
        Wait::Unavailable
    ));
    assert!(matches!(
        reap_child(&mut child, key, &mut missing),
        Wait::Unavailable
    ));
    assert!(missing.is_none());
}
#[test]
fn qmp_handoff_moves_the_only_actor_endpoint() {
    use std::io::{Read, Write};

    let (actor, mut child) = UnixStream::pair().unwrap();
    let child_id = object_id(child.as_fd()).unwrap();
    let (stderr, _writer) = io::pipe().unwrap();
    let mut stdio = Stdio {
        qmp_peer: Some(actor),
        qmp: child_id,
        bios: child_id,
        _stderr: stderr.into(),
    };
    let mut observer = stdio.take_qmp().unwrap();
    assert!(matches!(stdio.take_qmp(), Err(Error::Stale)));
    observer.write_all(b"qmp").unwrap();
    let mut message = [0; 3];
    child.read_exact(&mut message).unwrap();
    assert_eq!(&message, b"qmp");
    assert_eq!(stdio.qmp, child_id);
    drop(observer);
    assert_eq!(child.read(&mut message).unwrap(), 0);
}
