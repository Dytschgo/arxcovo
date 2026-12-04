#[test]
fn installed_boot_phases_clamp_to_their_own_budgets_and_the_start_cutoff() {
    let now = tokio::time::Instant::now();
    let tick = Duration::from_nanos(1);
    let setup = Duration::from_mins(1);
    let ready = crate::vm::guest::GUEST_READY_BUDGET;
    assert_eq!(ready, Duration::from_mins(3));
    // A distant start cutoff leaves each phase its own budget.
    let distant = now + Duration::from_mins(6);
    assert_eq!(setup_cutoff(distant, now), now + setup);
    assert_eq!(guest_ready_cutoff(distant, now), now + ready);
    // One tick either side of each nested budget.
    for (cutoff, budget) in [
        (setup_cutoff as fn(_, _) -> _, setup),
        (guest_ready_cutoff as fn(_, _) -> _, ready),
    ] {
        assert_eq!(cutoff(now + budget - tick, now), now + budget - tick);
        assert_eq!(cutoff(now + budget, now), now + budget);
        assert_eq!(cutoff(now + budget + tick, now), now + budget);
    }
    // A late accepted `cont` cannot extend readiness past the start cutoff.
    let accepted = distant - Duration::from_secs(10);
    assert_eq!(guest_ready_cutoff(distant, accepted), distant);
}

#[tokio::test]
async fn guest_ready_cutoff_counts_the_terminal_sample_after_accepted_cont() {
    let accepted = std::cell::Cell::new(None);
    let samples = std::cell::Cell::new(0_u32);
    let now = tokio::time::Instant::now();
    let (setup_by, boot_by) = (now + Duration::from_mins(1), now + Duration::from_mins(6));
    let lag = Duration::from_millis(200);
    let ((), ready_by) = monitor_setup(
        async {
            accepted.set(Some(tokio::time::Instant::now()));
            Ok::<_, NativeRefusal>(())
        },
        || {
            samples.set(samples.get() + 1);
            // The terminal sample after the accepted `cont` is slow.
            if accepted.get().is_some() {
                std::thread::sleep(lag);
            }
            Ok(())
        },
        &Shutdown::default(),
        setup_by,
        boot_by,
    )
    .await
    .unwrap();
    let accepted = accepted.get().unwrap();
    let budget = crate::vm::guest::GUEST_READY_BUDGET;
    assert!(samples.get() >= 2, "the terminal sample did not run");
    assert!(ready_by >= accepted + budget);
    assert!(
        ready_by < accepted + budget + lag,
        "the guest-ready phase started after the terminal sample"
    );
}

#[test]
fn stop_retry_demotes_a_graceful_exit_while_the_job_still_has_a_process() {
    for guest in [false, true] {
        for clean in [false, true] {
            assert_eq!(
                demote_on_live_job((guest, clean), true),
                ((guest, clean), false)
            );
            assert_eq!(
                demote_on_live_job((guest, clean), false),
                ((guest, false), true)
            );
        }
    }
}

#[tokio::test]
async fn failed_terminate_keeps_the_demoted_observation_for_the_exact_release() {
    // A cached graceful exit meets a live Job whose termination fails.
    let mut cache = Some((true, true));
    let terminated = std::cell::Cell::new(0);
    let failed = retry_shutdown_observation(&mut cache, false, || {
        terminated.set(terminated.get() + 1);
        Err(io::Error::other("fixture terminate failure"))
    });
    assert_eq!(failed, None);
    assert_eq!(terminated.get(), 1);
    assert_eq!(cache, Some((true, false)), "the dirty downgrade was lost");
    // The next retry finds an empty Job and must not reuse the clean exit.
    let observed = retry_shutdown_observation(&mut cache, true, || {
        panic!("an empty Job needs no termination")
    })
    .unwrap();
    assert_eq!(observed, (true, false));
    // The exact proof: exited child, empty Job, joined workers and
    // reacquired writer exclusions. Its disposition stays dirty.
    let (disposition, held) = finish_release_held(
        StopEvidence {
            guest_shutdown: observed.0,
            clean_process_exit: observed.1,
            process_exited: true,
            job_empty: true,
            workers_joined: true,
            ..StopEvidence::default()
        },
        tokio::time::Instant::now() + Duration::from_secs(2),
        || Ok(()),
        || true,
    )
    .await;
    assert_eq!(disposition, StopDisposition::DirtyRelease);
    assert!(held.is_some());
}

#[test]
fn paused_launch_attributes_and_single_process_job_are_applied() {
    let mut attributes = Attributes::new(4).unwrap();
    attributes.insert_paused_policy().unwrap();
    assert_eq!(&*attributes.values()[0], &[0x1110_0000_0000_0000]);
    assert_eq!(&*attributes.values()[1], &[1]);
    let job = Job::with_process_limit(2 << 30, None, Some(1)).unwrap();
    let mut actual = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    job.query(JobObjectExtendedLimitInformation, &mut actual)
        .unwrap();
    assert_eq!(actual.BasicLimitInformation.ActiveProcessLimit, 1);
    assert_eq!(
        actual.BasicLimitInformation.LimitFlags,
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_JOB_MEMORY
    );
}

/// A synthetic native stdout: one partial QMP record, then the end.
struct ScriptedPipe(std::collections::VecDeque<io::Result<&'static [u8]>>);

impl Read for ScriptedPipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.pop_front() {
            Some(Ok(bytes)) => {
                buf[..bytes.len()].copy_from_slice(bytes);
                Ok(bytes.len())
            }
            Some(Err(error)) => Err(error),
            None => Ok(0),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_stdout_read_failure_reaches_qmp_as_io_and_peer_close_as_eof() {
    use crate::vm::qmp::{ChannelError, Qmp};
    use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

    for (end, expected) in [
        (
            Some(io::Error::from_raw_os_error(
                ERROR_ACCESS_DENIED.cast_signed(),
            )),
            ChannelError::Io,
        ),
        // A closed peer end is the ordinary end of the child's output.
        (Some(io::ErrorKind::BrokenPipe.into()), ChannelError::Eof),
        (None, ChannelError::Eof),
    ] {
        let failed = end
            .as_ref()
            .is_some_and(|error| error.kind() != io::ErrorKind::BrokenPipe);
        let mut script = std::collections::VecDeque::from([Ok(&b"{\"QMP\":"[..])]);
        script.extend(end.map(Err));
        let cancel = Shutdown::default();
        let (output, worker) = start_output(
            ScriptedPipe(script),
            WorkerShutdown::from(&cancel),
            tokio::runtime::Handle::current(),
        )
        .unwrap();
        let refused = tokio::time::timeout(
            Duration::from_secs(2),
            Qmp::handshake(output, tokio::io::sink(), &Shutdown::default()),
        )
        .await
        .unwrap()
        .err();
        assert_eq!(refused, Some(expected));
        let joined = tokio::task::spawn_blocking(move || worker.0.join().unwrap())
            .await
            .unwrap();
        assert_eq!(joined.is_err(), failed);
        if failed {
            assert_eq!(
                joined.unwrap_err().raw_os_error(),
                Some(ERROR_ACCESS_DENIED.cast_signed())
            );
        }
    }
}

#[tokio::test]
async fn docker_trial_listener_belongs_to_the_held_fixture_child() {
    use qualification::docker_trial::witness::listener;
    use std::net::{Ipv4Addr, TcpListener};

    let foreign = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let lease = crate::vm::static_web::OriginPortLease::acquire().unwrap();
    let lease_port = lease.port();
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, lease_port)).is_err());
    let Some((mut child, stdio)) = fixture_spawn(
        "vm::windows::tests::fixture_listener",
        usize::from(lease_port),
    ) else {
        return;
    };
    let pid = child.verify_live().unwrap();
    let (mut read, mut write, workers) = start_stdio(stdio, std::sync::Arc::default()).unwrap();
    let reservation = lease.take_for_handoff().unwrap();
    assert!(lease.take_for_handoff().is_none());
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, lease_port)).is_err());
    child
        .resume_checked_with_handoff(
            &Shutdown::default(),
            Some(tokio::time::Instant::now() + Duration::from_secs(2)),
            &mut || Ok(std::time::Instant::now()),
            || drop(reservation),
        )
        .unwrap();
    ready(&mut read).await;
    let port = tokio::time::timeout(Duration::from_secs(2), read.read_u16_le())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(port, lease_port);
    assert!(listener(&child, port).unwrap().check(port, pid).is_ok());
    assert!(listener(&child, foreign.local_addr().unwrap().port()).is_err());
    assert!(listener(&child, 0).is_err());
    write.write_all(&[42]).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    child.reap(deadline).await.unwrap();
    assert_eq!(child.exit_code(), Ok(0));
    assert!(listener(&child, port).is_err());
    workers.join(deadline).await.unwrap();
}

#[tokio::test]
async fn creation_time_job_holds_child_and_excludes_other_inheritable_handles() {
    let attrs = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap(),
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    // A separate inheritable event is deliberately absent from the handle list.
    let probe = unsafe { owned(CreateEventW(&raw const attrs, 1, 0, null())) }.unwrap();
    let Some((mut child, stdio)) = fixture_launch(probe.as_raw_handle() as usize) else {
        return;
    };
    let pid = child.verify_live().unwrap();
    assert_eq!(child.job.active().unwrap(), 1);
    let (mut read, mut write, workers) = start_stdio(stdio, std::sync::Arc::default()).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(30), read.read_u8())
            .await
            .is_err()
    );
    child.resume().unwrap();
    ready(&mut read).await;
    assert_eq!(child.verify_live().unwrap(), pid);
    assert!(!wait(&probe, 0).unwrap());
    write.write_all(&[42]).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    child.reap(deadline).await.unwrap();
    assert_eq!(child.exit_code(), Ok(0));
    workers.join(deadline).await.unwrap();
}

#[tokio::test]
async fn losing_the_sole_job_handle_reaps_the_owned_process() {
    let Some((mut child, stdio)) = fixture_launch(0) else {
        return;
    };
    let process = child.process.try_clone().unwrap();
    let (mut read, _write, workers) = start_stdio(stdio, std::sync::Arc::default()).unwrap();
    child.resume().unwrap();
    ready(&mut read).await;
    assert!(!wait(&process, 0).unwrap());
    drop(child);
    assert!(wait(&process, 2000).unwrap());
    workers
        .join(tokio::time::Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
}

#[test]
fn supervisor_loss_reaps_the_job_child_through_kill_on_close() {
    use std::{io::BufRead, process::Stdio as Pipe, sync::mpsc};

    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).unwrap();
    let nonce = hex::encode(nonce);
    // A plain disposable parent: this observer creates no Job for it.
    let mut parent = KillOnDrop(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", SUPERVISOR, "--ignored", "--nocapture"])
            .env(NONCE, &nonce)
            // The parent reports; this observer applies the CI policy.
            .env_remove("CI")
            .stdin(Pipe::null())
            .stdout(Pipe::piped())
            .stderr(Pipe::null())
            .spawn()
            .unwrap(),
    );
    let stdout = parent.0.stdout.take().unwrap();
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines().take(64) {
            let Ok(line) = line else { break };
            if let Some(at) = line.find("ARX_SUPERVISOR") {
                let _ = send.send(line[at..].to_owned());
                break;
            }
        }
    });
    let report = receive
        .recv_timeout(Duration::from_secs(10))
        .expect("supervisor fixture report");
    let fields: Vec<&str> = report.split(' ').collect();
    let pid: u32 = match fields.as_slice() {
        ["ARX_SUPERVISOR_UNSUPPORTED", seen] if *seen == nonce => {
            skip_unsupported("vm-supervisor-loss");
            return;
        }
        ["ARX_SUPERVISOR", pid, seen] if *seen == nonce => pid.parse().unwrap(),
        _ => panic!("unexpected supervisor report"),
    };
    // Only a wait right: no Job, process-control or thread authority.
    let grandchild = unsafe { owned(OpenProcess(SYNCHRONIZE, 0, pid)) }.unwrap();
    // The live parent holds the grandchild's handle, so the PID was not reused.
    assert!(
        parent.0.try_wait().unwrap().is_none(),
        "parent exited early"
    );
    assert!(!wait(&grandchild, 0).unwrap(), "grandchild exited early");
    parent.0.kill().unwrap();
    assert!(
        wait(&grandchild, 2000).unwrap(),
        "kill-on-close Job did not reap the grandchild after supervisor loss"
    );
    parent.0.wait().unwrap();
}

#[tokio::test]
async fn wrong_pipe_server_is_refused_before_any_exchange_and_cancel_is_bounded() {
    let Some((child, _stdio)) = fixture_launch(0) else {
        return;
    };
    let (user_data, user) = current_user();
    // `user_data` backs this SID for the rest of the test.
    let me = unsafe { (*user_data.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let network = LocalSid::parse("S-1-5-2").unwrap();
    let system = LocalSid::parse("S-1-5-18").unwrap();
    let expected = [
        vm_acl::Entry {
            deny: true,
            sid: network.0,
            mask: FILE_ALL_ACCESS,
        },
        vm_acl::Entry {
            deny: false,
            sid: me,
            mask: FILE_ALL_ACCESS,
        },
        vm_acl::Entry {
            deny: false,
            sid: system.0,
            mask: FILE_ALL_ACCESS,
        },
    ];
    let descriptor = Descriptor::parse(&format!(
        "O:{user}D:P(D;;FA;;;NU)(A;;FA;;;{user})(A;;FA;;;SY)"
    ));
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap(),
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let serial = SerialName::generate().unwrap();
    let name = wide(format!(r"\\.\pipe\{}", serial.basename()));
    // This test process, not the held child, serves the pipe.
    let server = unsafe {
        owned(CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            4096,
            0,
            &raw const attributes,
        ))
    }
    .unwrap();
    // The endpoint carries exactly the owner and DACL connect_serial is
    // told to expect, so the server PID is the only property that differs.
    assert!(
        unsafe { vm_acl::exact(&server, me, &expected) },
        "fixture pipe descriptor differs from the expected one"
    );
    assert_ne!(
        unsafe { GetCurrentProcessId() },
        child.verify_live().unwrap()
    );
    let cancel = Shutdown::default();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let error = connect_serial(&serial, &child, me, &expected, &cancel, deadline)
        .await
        .unwrap_err();
    assert_eq!(error, NativeRefusal::GuestEndpointUnverified);
    cancel.cancel();
    let unknown = SerialName::generate().unwrap();
    assert!(
        connect_serial(&unknown, &child, me, &expected, &cancel, deadline)
            .await
            .is_err()
    );
    child.job.terminate().unwrap();
    child.reap(deadline).await.unwrap();
}

#[tokio::test]
async fn resume_rechecks_resources_immediately_before_releasing_the_thread() {
    let Some((mut child, stdio)) = fixture_launch(0) else {
        return;
    };
    let (mut read, mut write, workers) = start_stdio(stdio, std::sync::Arc::default()).unwrap();
    let mut calls = 0;
    let fresh = Shutdown::default();
    let refused = child.resume_checked(&fresh, &mut || {
        calls += 1;
        Err(NativeRefusal::ReservesUnverified)
    });
    assert_eq!(refused, Err(NativeRefusal::ReservesUnverified));
    assert_eq!(calls, 1);
    assert!(child.suspended.is_some(), "thread released after a refusal");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), read.read_u8())
            .await
            .is_err(),
        "the refused child ran"
    );
    // Cancellation refuses before any resource sample is taken.
    let cancelled = Shutdown::default();
    cancelled.cancel();
    let refused = child.resume_checked(&cancelled, &mut || {
        calls += 1;
        Ok(std::time::Instant::now())
    });
    assert_eq!(refused, Err(NativeRefusal::JobUnverified));
    assert_eq!(calls, 1);
    assert!(child.suspended.is_some());
    child
        .resume_checked(&fresh, &mut || {
            calls += 1;
            Ok(std::time::Instant::now())
        })
        .unwrap();
    assert_eq!(calls, 2);
    ready(&mut read).await;
    write.write_all(&[42]).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    child.reap(deadline).await.unwrap();
    workers.join(deadline).await.unwrap();
}

#[tokio::test]
async fn resume_refuses_once_the_effect_cutoff_or_cancellation_lands_during_revalidation() {
    let Some((mut child, stdio)) = fixture_launch(0) else {
        return;
    };
    let (mut read, mut write, workers) = start_stdio(stdio, std::sync::Arc::default()).unwrap();
    let fresh = Shutdown::default();
    // The cutoff is still ahead when resume starts and is reached while
    // the otherwise valid sample runs; the thread must stay suspended.
    let cutoff = tokio::time::Instant::now() + Duration::from_millis(20);
    let mut calls = 0;
    let refused = child.resume_checked_by(&fresh, cutoff, &mut || {
        calls += 1;
        std::thread::sleep(Duration::from_millis(40));
        Ok(std::time::Instant::now())
    });
    assert!(tokio::time::Instant::now() >= cutoff);
    assert_eq!(refused, Err(NativeRefusal::JobUnverified));
    assert_eq!(calls, 1);
    assert!(child.suspended.is_some(), "thread released at the cutoff");
    // Cancellation landing inside a valid sample also keeps it held.
    let cancel = Shutdown::default();
    let ahead = tokio::time::Instant::now() + Duration::from_secs(30);
    let refused = child.resume_checked_by(&cancel, ahead, &mut || {
        calls += 1;
        cancel.cancel();
        Ok(std::time::Instant::now())
    });
    assert_eq!(refused, Err(NativeRefusal::JobUnverified));
    assert_eq!(calls, 2);
    assert!(child.suspended.is_some(), "thread released after cancel");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), read.read_u8())
            .await
            .is_err(),
        "the held child ran"
    );
    // With the cutoff still ahead after the sample, the child runs.
    child
        .resume_checked_by(&fresh, ahead, &mut || {
            calls += 1;
            Ok(std::time::Instant::now())
        })
        .unwrap();
    assert_eq!(calls, 3);
    assert!(child.suspended.is_none());
    ready(&mut read).await;
    write.write_all(&[42]).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    child.reap(deadline).await.unwrap();
    workers.join(deadline).await.unwrap();
}

#[tokio::test]
async fn resume_refuses_when_cancellation_or_the_cutoff_lands_during_the_handoff() {
    let Some((mut child, stdio)) = fixture_launch(0) else {
        return;
    };
    let (mut read, mut write, workers) = start_stdio(stdio, std::sync::Arc::default()).unwrap();
    let mut samples = 0;
    let mut handoffs = 0;
    // Cancellation arrives inside the handoff, after the post-sample guard
    // already passed.
    let cancel = Shutdown::default();
    let ahead = tokio::time::Instant::now() + Duration::from_secs(30);
    let refused = child.resume_checked_with_handoff(
        &cancel,
        Some(ahead),
        &mut || {
            samples += 1;
            Ok(std::time::Instant::now())
        },
        || {
            handoffs += 1;
            assert!(!cancel.is_cancelled());
            cancel.cancel();
        },
    );
    assert_eq!(refused, Err(NativeRefusal::JobUnverified));
    assert_eq!((samples, handoffs), (1, 1));
    assert!(child.suspended.is_some(), "thread released after cancel");
    // The cutoff is still ahead after the sample and is crossed while the
    // handoff blocks.
    let fresh = Shutdown::default();
    let cutoff = tokio::time::Instant::now() + Duration::from_millis(300);
    let refused = child.resume_checked_with_handoff(
        &fresh,
        Some(cutoff),
        &mut || {
            samples += 1;
            Ok(std::time::Instant::now())
        },
        || {
            handoffs += 1;
            let now = tokio::time::Instant::now();
            assert!(now < cutoff);
            std::thread::sleep((cutoff - now) + Duration::from_millis(5));
        },
    );
    assert!(tokio::time::Instant::now() >= cutoff);
    assert_eq!(refused, Err(NativeRefusal::JobUnverified));
    assert_eq!((samples, handoffs), (2, 2));
    assert!(child.suspended.is_some(), "thread released at the cutoff");
    assert!(
        tokio::time::timeout(Duration::from_millis(50), read.read_u8())
            .await
            .is_err(),
        "the held child ran"
    );
    // With both still clear after the handoff, the child is released.
    child
        .resume_checked_with_handoff(
            &fresh,
            Some(tokio::time::Instant::now() + Duration::from_secs(30)),
            &mut || {
                samples += 1;
                Ok(std::time::Instant::now())
            },
            || handoffs += 1,
        )
        .unwrap();
    assert_eq!((samples, handoffs), (3, 3));
    assert!(child.suspended.is_none());
    ready(&mut read).await;
    write.write_all(&[42]).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    child.reap(deadline).await.unwrap();
    workers.join(deadline).await.unwrap();
}

#[test]
fn attribute_values_outlive_the_list_on_a_creation_error() {
    let job = Job::new(64 * 1024 * 1024, None).unwrap();
    // The guard copies values, so a caller's temporary array may end first.
    let mut attributes = Attributes::new(2).unwrap();
    {
        let temporary = [job.0.as_raw_handle()];
        attributes
            .insert(PROC_THREAD_ATTRIBUTE_JOB_LIST as usize, &temporary)
            .unwrap();
        assert_ne!(
            attributes.values()[0].as_ptr(),
            temporary.as_ptr().cast::<usize>()
        );
    }
    assert_eq!(&*attributes.values()[0], &[job.0.as_raw_handle() as usize]);
    drop(attributes);
    // Failure injection: both attributes are set, then creation fails.
    let (child_io, _parent_io) = fixture_stdio();
    let image = std::env::current_exe().unwrap();
    let missing = image.with_file_name("arx-missing-fixture-image.exe");
    let args: [String; 0] = [];
    let launch = Launch::Fixture {
        image: &missing,
        args: &args,
    };
    for _ in 0..32 {
        let failure = create_suspended(
            &launch,
            image.parent().unwrap(),
            &fixture_environment(0),
            &Assignment::Job(&job),
            &child_io,
        )
        .err()
        .expect("missing test image refused");
        assert_eq!(failure.stage, SpawnStage::Create);
        assert_eq!(
            failure.error.raw_os_error(),
            Some(ERROR_FILE_NOT_FOUND.cast_signed())
        );
    }
    assert_eq!(job.active().unwrap(), 0);
}
