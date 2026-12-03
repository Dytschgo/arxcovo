mod tests {
    use std::os::unix::fs::{DirBuilderExt, FileExt};
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use arx_guest::{Request, Response, ScriptStatus, read_frame, write_frame};

    use super::*;

    const CHALLENGE: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn inherited_sigchld_ignore_is_reset_and_child_stays_waitable() {
        const PROBE: &str = "ARX_TEST_INHERITED_SIGCHLD";
        if std::env::var_os(PROBE).is_some() {
            assert_eq!(sigchld_action().unwrap().sa_sigaction, libc::SIG_IGN);
            ignore_sigchld().unwrap();
            assert_ne!(sigchld_action().unwrap().sa_flags & libc::SA_NOCLDWAIT, 0);
            assert!(ReapOwner::verify().is_err());

            let owner = ReapOwner::establish().unwrap();
            let action = sigchld_action().unwrap();
            assert_eq!(action.sa_sigaction, libc::SIG_DFL);
            assert_eq!(action.sa_flags & libc::SA_NOCLDWAIT, 0);
            let deadline = Instant::now() + TEST_HANG_GUARD;
            let mut child = PreparedScript::new("exit 7")
                .unwrap()
                .fork(&owner, ChildSetup::default())
                .unwrap();
            assert!(child.wait_exec(deadline).unwrap());
            let observed = observe_until(
                || child.wait_status(libc::WNOWAIT),
                || pause_until(deadline),
            )
            .unwrap();
            assert_eq!(observed.outcome(), ScriptOutcome::Exited { exit_code: 7 });
            if let Some(pidfd) = &child.pidfd {
                match wait_child(
                    libc::P_PIDFD,
                    pidfd.as_raw_fd() as libc::id_t,
                    libc::WNOWAIT,
                ) {
                    Ok(status) => {
                        assert_eq!(status.and_then(|status| status.code()), Some(7));
                        eprintln!("pidfd wait fixture exercised");
                    }
                    Err(error) => assert_eq!(error.raw_os_error(), Some(libc::EINVAL)),
                }
            }
            // Exercise the numeric fallback against the same waitable child.
            child.pidfd = None;
            assert_eq!(
                child.try_wait().unwrap().and_then(|status| status.code()),
                Some(7)
            );
            assert_eq!(
                child.wait_status(libc::WNOWAIT).unwrap_err().raw_os_error(),
                Some(libc::ECHILD)
            );
            return;
        }

        let mut probe = Command::new(std::env::current_exe().unwrap());
        probe.env(PROBE, "1").args([
            "--exact",
            "platform::linux::tests::inherited_sigchld_ignore_is_reset_and_child_stays_waitable",
            "--nocapture",
        ]);
        // SAFETY: the callback only installs a fixed sigaction with libc.
        unsafe { probe.pre_exec(ignore_sigchld) };
        let deadline = Instant::now() + TEST_HANG_GUARD;
        let mut probe = probe.spawn().unwrap();
        loop {
            if let Some(status) = probe.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            if pause_until(deadline).is_err() {
                let _ = probe.kill();
                probe.wait().unwrap();
                panic!("SIGCHLD probe did not exit");
            }
        }
    }

    fn ignore_sigchld() -> io::Result<()> {
        // SAFETY: glibc sigaction reads the initialized action from this stack.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = libc::SIG_IGN;
            action.sa_flags = libc::SA_NOCLDWAIT;
            if libc::sigemptyset(&mut action.sa_mask) != 0
                || libc::sigaction(libc::SIGCHLD, &action, std::ptr::null_mut()) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[test]
    fn shell_status_and_output_redaction() {
        for (script, expected) in [
            (
                "printf arx-script-sentinel; printf arx-script-sentinel >&2; \
                 test /proc/$$/fd/1 -ef /dev/null && test /proc/$$/fd/2 -ef /dev/null",
                ScriptOutcome::Exited { exit_code: 0 },
            ),
            ("exit 7", ScriptOutcome::Exited { exit_code: 7 }),
            ("kill -TERM $$", ScriptOutcome::Terminated),
        ] {
            let mut child = launched(script, ChildSetup::default());
            let observed = observe(&mut child, Instant::now() + TEST_HANG_GUARD).unwrap();
            if matches!(observed, Observation::Deadline) {
                child.kill().unwrap();
                reap(&mut child, Instant::now() + TEST_HANG_GUARD).unwrap();
            }
            assert_eq!(observed.outcome(), expected);
        }
        let read_only = File::open("/dev/null").unwrap();
        let mut child = PreparedScript::new("exit 0")
            .unwrap()
            .fork(
                &ReapOwner::verify().unwrap(),
                ChildSetup {
                    procs: Some(read_only.as_raw_fd()),
                    ..ChildSetup::default()
                },
            )
            .unwrap();
        assert!(!child.wait_exec(Instant::now() + TEST_HANG_GUARD).unwrap());
        reap(&mut child, Instant::now() + TEST_HANG_GUARD).unwrap();
    }

    #[test]
    fn short_deadline_kills_process_group_and_reaps_owned_child() {
        let mut gate = HeldGate::open();
        let (mut pipe, output) = io::pipe().unwrap();
        let mut child = launched(
            concat!(
                "/bin/sh -c 'read _ <&3 || { printf '\\''%s\\n'\\'' failed; exit 1; }; ",
                "printf '\\''%s\\n'\\'' held; read _ <&3' & printf '%s\\n' \"$!\"; wait"
            ),
            ChildSetup {
                stdout: Some(output.as_raw_fd()),
                gate: Some(gate.fd()),
                ..ChildSetup::default()
            },
        );
        drop(output);
        let descendant = read_pid(&mut pipe);
        // SAFETY: getpgid reads kernel state and has no pointer parameters.
        assert_eq!(unsafe { libc::getpgid(descendant) }, child.pid);
        assert_blocked_until_release(&mut pipe, &mut gate);
        // The second read is still blocked, so the descendant is still in the group.
        assert_eq!(unsafe { libc::getpgid(descendant) }, child.pid);
        // The descendant is held on the gate, so this deadline is already due
        // and observe classifies it without sleeping.
        assert!(matches!(
            observe(&mut child, Instant::now()).unwrap(),
            Observation::Deadline
        ));
        let pid = child.pid;
        child.kill().unwrap();
        reap(&mut child, Instant::now() + TEST_HANG_GUARD).unwrap();
        assert_eq!(
            child.try_wait().unwrap().unwrap().signal(),
            Some(libc::SIGKILL)
        );
        // SAFETY: a null status pointer discards the result. WNOHANG bounds the call.
        assert_eq!(
            unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) },
            -1
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
        ready(&pipe);
        assert_eq!(
            pipe.read(&mut [0]).unwrap(),
            0,
            "descendant still owns output pipe"
        );
    }

    #[test]
    fn unqualified_executor_never_reports_a_timeout() {
        let requests = script_request("while :; do :; done");
        let mut responses = Vec::new();
        assert_eq!(
            serve_connection(&requests[..], &mut responses, None),
            Ok(())
        );
        let mut responses = &responses[..];
        expect_hello(&mut responses, ScriptExecution::Unavailable);
        assert!(matches!(
            read_frame::<Response>(&mut responses).unwrap(),
            Some(Response::ScriptResult {
                id: 1,
                status: ScriptStatus::Unavailable,
                exit_code: None,
            })
        ));
        assert!(responses.is_empty());
    }

    #[test]
    fn containment_failure_suppresses_result_and_redacts_diagnostic() {
        let requests = script_request("printf arx-private-script");
        let root = CgroupRoot {
            path: PathBuf::from("/proc/self/cgroup"),
            owner: effective_uid(),
        };
        let mut responses = Vec::new();
        assert_eq!(
            serve_connection(
                &requests[..],
                &mut responses,
                Some(ScriptRunner::new(root, None, ReapOwner::verify().unwrap()))
            ),
            Err("script containment failed")
        );
        let mut responses = &responses[..];
        expect_hello(&mut responses, ScriptExecution::Available);
        assert!(
            responses.is_empty(),
            "untrustworthy result reached the wire"
        );
    }

    #[test]
    fn stalled_pre_exec_child_releases_port_and_is_reaped() {
        let fixture = Arc::new(FakeCgroups::new());
        // The child stalls before joining. The command cgroup stays empty.
        fs::write(fixture.0.join("cgroup.events"), b"populated 0\n").unwrap();
        let (mut peer, port) = io::pipe().unwrap();
        let (started, ready) = io::pipe().unwrap();
        let (gate, _held_gate) = io::pipe().unwrap();
        let stall = StallWatchdog {
            child: StallBeforeExec {
                ready: ready.as_raw_fd(),
                gate: gate.as_raw_fd(),
            },
            ready: started,
            receipt: Cell::new(None),
        };
        let mut runner = fixture.runner();
        runner.cleanup_budget = TEST_HANG_GUARD;
        runner.port = Some(port.as_fd());
        runner.stall = Some(&stall);
        let result = serve_connection(script_request("exit 7").as_slice(), &port, Some(runner));
        drop(port);
        drop(ready);

        let (pid, inherited) = stall
            .receipt
            .get()
            .expect("child did not acknowledge the stall");
        assert!(pid > 0);
        wait_readable(peer.as_raw_fd(), Instant::now() + TEST_HANG_GUARD).unwrap();
        expect_hello(&mut peer, ScriptExecution::Available);
        let release = wait_readable(peer.as_raw_fd(), Instant::now() + TEST_HANG_GUARD)
            .and_then(|()| peer.read(&mut [0]));

        // SAFETY: pid came directly from the forked fixture child. WNOHANG
        // checks whether the runner already reaped it without blocking.
        let waited = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
        let reaped =
            waited == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD);
        if waited == 0 {
            // Keep the mutation witness from leaving its blocked child behind.
            let mut child = ScriptChild::new(pid, stall.ready);
            child.kill().unwrap();
            reap(&mut child, Instant::now() + TEST_HANG_GUARD).unwrap();
        }
        assert_eq!(release.expect("stalled child kept the port open"), 0);
        assert_eq!(inherited, 0, "the first child step did not close the port");
        assert!(reaped, "the watchdog did not reap the stalled child");
        assert_eq!(result, Err("script containment failed"));
    }

    #[test]
    fn production_exec_pipe_deadline_times_out() {
        // The stall watchdog replaces wait_exec. This fixture calls the
        // production pipe wait. The child holds the writer, and the injected
        // clock is still inside the budget, so only wait_readable's deadline
        // can time out.
        let (started, ready) = io::pipe().unwrap();
        let (gate, _held_gate) = io::pipe().unwrap();
        let mut held = PreparedScript::new("exit 7")
            .unwrap()
            .fork(
                &ReapOwner::verify().unwrap(),
                ChildSetup {
                    stall: Some(StallBeforeExec {
                        ready: ready.as_raw_fd(),
                        gate: gate.as_raw_fd(),
                    }),
                    ..ChildSetup::default()
                },
            )
            .unwrap();
        let expired = Instant::now();
        held.exec_now = Some(
            expired
                .checked_sub(Duration::from_millis(1))
                .expect("deadline is not the monotonic epoch"),
        );
        let error = held.wait_exec(expired).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            !held.deadline_boundary_reached,
            "already-due deadline must time out inside wait_readable"
        );
        held.kill().unwrap();
        reap(&mut held, Instant::now() + TEST_HANG_GUARD).unwrap();
        drop((started, ready, gate));

        // Exec closes the writer. Wait for that close under the hang guard:
        // expiry fails the test and is not the timeout under assertion.
        // The injected clock is then equal to a still-future deadline, so
        // only the production comparison can return TimedOut.
        let mut child = PreparedScript::new("exit 0")
            .unwrap()
            .fork(&ReapOwner::verify().unwrap(), ChildSetup::default())
            .unwrap();
        wait_readable(
            child.exec_reader.as_raw_fd(),
            Instant::now() + TEST_HANG_GUARD,
        )
        .expect("hang guard expired before the exec pipe was readable");
        let deadline = Instant::now() + Duration::from_secs(60);
        child.exec_now = Some(deadline);
        let error = child.wait_exec(deadline).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            child.deadline_boundary_reached,
            "timeout was not produced by the production deadline comparison"
        );
        reap(&mut child, Instant::now() + TEST_HANG_GUARD).unwrap();
    }

    #[test]
    fn production_cleanup_writes_kill_and_waits_for_empty_before_result() {
        let fixture = Arc::new(FakeCgroups::new());
        let release = Arc::clone(&fixture);
        let peer = thread::spawn(move || -> io::Result<()> {
            // The kill write is the latch. The hang guard only fails a peer
            // that never observes it; the success path does not sleep a budget.
            let deadline = Instant::now() + TEST_HANG_GUARD;
            while fs::read(release.0.join("cgroup.kill"))? != b"1" {
                pause_until(deadline)?;
            }
            // Keep the real events descriptor valid while changing its value.
            control(&release.0, "cgroup.events", effective_uid())?
                .write_all_at(b"0", b"populated ".len() as u64)
        });
        let (result, bytes) = run_exit_seven(fixture.runner());
        peer.join()
            .unwrap()
            .expect("production did not write cgroup.kill");
        assert_eq!(result, Ok(()));
        let mut bytes = bytes.as_slice();
        expect_hello(&mut bytes, ScriptExecution::Available);
        expect_exit_seven(&mut bytes);
    }

    #[test]
    fn production_cleanup_retires_without_result_while_group_stays_populated() {
        let fixture = Arc::new(FakeCgroups::new());
        let mut runner = fixture.runner();
        runner.cleanup_budget = Duration::from_millis(20);
        let (result, bytes) = run_exit_seven(runner);
        assert_eq!(fs::read(fixture.0.join("cgroup.procs")).unwrap(), b"0");
        assert_eq!(fs::read(fixture.0.join("cgroup.kill")).unwrap(), b"1");
        assert_retired(result, &bytes);
    }

    #[test]
    fn exit_observed_at_deadline_wins_over_timeout() {
        let clock = Cell::new(Duration::ZERO);
        let exit_time = Duration::from_millis(9);
        let deadline = Duration::from_millis(10);
        let result = observe_until(
            || Ok((clock.get() >= exit_time).then(|| ExitStatus::from_raw(7 << 8))),
            || {
                clock.set(deadline);
                Err(io::ErrorKind::TimedOut.into())
            },
        );
        assert_eq!(
            result.unwrap().outcome(),
            ScriptOutcome::Exited { exit_code: 7 }
        );
    }

    #[test]
    fn delegated_cgroup_kills_detached_descendant_and_confirms_empty() {
        // The held gate in this fixture runs only where a delegated cgroup v2
        // tree exists. Local QEMU provisions that tree; hosted CI does not, so
        // discovery fails and the test prints SKIP. That return is not gate
        // coverage. Hosted dash covers the same gate in the process-group
        // fixture, short_deadline_kills_process_group_and_reaps_owned_child.
        let owner = effective_uid();
        let service = if owner == 0 {
            SERVICE
        } else {
            "arx-guest-test.service"
        };
        let discover = || {
            if owner == 0 {
                CgroupRoot::qualify()
            } else {
                CgroupRoot::discover(service, owner)
            }
        };
        let root = match discover() {
            Ok(root) => root,
            Err(reason) => {
                // One line, then return. This is not a pass of the held gate.
                eprintln!("SKIP delegated-cgroup: {reason:?}");
                return;
            }
        };
        let mut group = root.new_command().unwrap();
        let mut gate = HeldGate::open();
        let (mut pipe, output) = io::pipe().unwrap();
        let mut child = launched(
            concat!(
                "setsid /bin/sh -c 'printf \"%s\\n\" \"$$\"; ",
                "read _ <&3 || { printf '\\''%s\\n'\\'' failed; exit 1; }; ",
                "printf '\\''%s\\n'\\'' held; read _ <&3' & exit 0"
            ),
            ChildSetup {
                procs: Some(group.procs.as_raw_fd()),
                drop_privileges: owner == 0,
                stdout: Some(output.as_raw_fd()),
                gate: Some(gate.fd()),
                ..ChildSetup::default()
            },
        );
        drop(output);
        let descendant = read_pid(&mut pipe);
        // SAFETY: getsid reads kernel state and has no pointer parameters.
        assert_eq!(unsafe { libc::getsid(descendant) }, descendant);
        assert_blocked_until_release(&mut pipe, &mut gate);
        assert_eq!(unsafe { libc::getsid(descendant) }, descendant);
        assert_eq!(
            observe(&mut child, Instant::now() + TEST_HANG_GUARD)
                .unwrap()
                .outcome(),
            ScriptOutcome::Exited { exit_code: 0 }
        );
        assert!(group.populated().unwrap());
        assert!(matches!(discover(), Err(Qualification::CommandSlot)));
        group.kill().unwrap();
        group.wait_empty(Instant::now() + TEST_HANG_GUARD).unwrap();
        root.remove_command(&group).unwrap();
        ready(&pipe);
        assert_eq!(pipe.read(&mut [0]).unwrap(), 0);
        assert!(!group.path.exists());
        let runner = ScriptRunner::new(root, None, ReapOwner::verify().unwrap());
        if owner == 0 {
            assert_eq!(
                runner
                    .run(
                        "test \"$(id -u):$(id -g):$(id -G)\" = 65534:65534:65534",
                        TEST_HANG_GUARD,
                    )
                    .unwrap(),
                ScriptOutcome::Exited { exit_code: 0 }
            );
        }
        // The loop cannot finish. Reaching `held` above and spending this
        // whole budget are both required; a return before either is not coverage.
        let timeout = Duration::from_millis(50);
        let started = Instant::now();
        assert_eq!(
            runner.run("while :; do :; done", timeout).unwrap(),
            ScriptOutcome::TimedOut
        );
        assert!(
            started.elapsed() >= timeout,
            "delegated-cgroup returned before the production timeout"
        );
        assert!(!group.path.exists());

        let (result, responses) = run_exit_seven(runner);
        assert_eq!(result, Ok(()));
        let mut responses = &responses[..];
        expect_hello(&mut responses, ScriptExecution::Available);
        expect_exit_seven(&mut responses);
        eprintln!("cgroup fixture exercised");
    }

    struct FakeCgroups(PathBuf);

    impl FakeCgroups {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let name = format!(
                "arx-guest-cgroup-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(name);
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            let fixture = Self(path);
            for (file, contents) in [
                ("cgroup.procs", &b""[..]),
                ("cgroup.kill", &b""[..]),
                ("cgroup.events", &b"populated 1\n"[..]),
            ] {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(fixture.0.join(file))
                    .unwrap()
                    .write_all(contents)
                    .unwrap();
            }
            fixture
        }

        fn runner<'port>(self: &Arc<Self>) -> ScriptRunner<'port> {
            ScriptRunner {
                cgroups: Box::new(Arc::clone(self)),
                port: None,
                reap_owner: ReapOwner::verify().unwrap(),
                max_budget: TEST_HANG_GUARD,
                cleanup_budget: TEST_HANG_GUARD,
                drop_privileges: false,
                stall: None,
            }
        }
    }

    impl CommandCgroups for Arc<FakeCgroups> {
        fn new_command(&self) -> io::Result<CommandGroup> {
            CommandGroup::open_controls(&self.0, effective_uid())
        }

        fn remove_command(&self, _: &CommandGroup) -> io::Result<()> {
            // Regular fixture files are removed by Drop. The production
            // read and write operations still use the same open controls.
            Ok(())
        }
    }

    impl Drop for FakeCgroups {
        fn drop(&mut self) {
            for file in ["cgroup.procs", "cgroup.kill", "cgroup.events"] {
                let _ = fs::remove_file(self.0.join(file));
            }
            let _ = fs::remove_dir(&self.0);
        }
    }

    fn run_exit_seven(runner: ScriptRunner<'_>) -> (Result<(), &'static str>, Vec<u8>) {
        let mut bytes = Vec::new();
        let result = serve_connection(
            script_request("exit 7").as_slice(),
            &mut bytes,
            Some(runner),
        );
        (result, bytes)
    }

    fn assert_retired(result: Result<(), &'static str>, mut bytes: &[u8]) {
        expect_hello(&mut bytes, ScriptExecution::Available);
        assert!(bytes.is_empty(), "untrustworthy result reached the wire");
        assert_eq!(result, Err("script containment failed"));
    }

    fn expect_exit_seven(responses: &mut &[u8]) {
        assert!(matches!(
            read_frame::<Response>(responses).unwrap(),
            Some(Response::ScriptResult {
                id: 1,
                status: ScriptStatus::Exited,
                exit_code: Some(7),
            })
        ));
        assert!(responses.is_empty());
    }

    fn script_request(script: &str) -> Vec<u8> {
        let mut requests = Vec::new();
        write_frame(
            &mut requests,
            &Request::Hello {
                version: 1,
                challenge: CHALLENGE.into(),
            },
        )
        .unwrap();
        write_frame(
            &mut requests,
            &Request::RunScript {
                id: 1,
                script: script.into(),
                // Failure bound for scripts that do exit. Aligned with the hang guard.
                timeout_s: 5,
            },
        )
        .unwrap();
        requests
    }

    fn expect_hello(responses: &mut impl Read, script_execution: ScriptExecution) {
        assert!(matches!(
            read_frame::<Response>(responses).unwrap(),
            Some(Response::HelloAck {
                version: 1,
                challenge,
                script_execution: advertised,
            }) if challenge == CHALLENGE && advertised == script_execution
        ));
    }

    fn launched(script: &str, setup: ChildSetup) -> ScriptChild {
        let mut child = PreparedScript::new(script)
            .unwrap()
            .fork(&ReapOwner::verify().unwrap(), setup)
            .unwrap();
        assert!(child.wait_exec(Instant::now() + TEST_HANG_GUARD).unwrap());
        child
    }

    fn read_pid(pipe: &mut PipeReader) -> libc::pid_t {
        read_line(pipe).trim_end().parse().unwrap()
    }

    fn read_line(pipe: &mut PipeReader) -> String {
        let mut line = Vec::new();
        let deadline = Instant::now() + TEST_HANG_GUARD;
        loop {
            wait_readable(pipe.as_raw_fd(), deadline)
                .expect("hang guard expired before the fixture line");
            let mut byte = [0];
            assert_eq!(
                pipe.read(&mut byte).unwrap(),
                1,
                "stdout closed before the fixture line finished"
            );
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
            assert!(line.len() <= 32, "fixture line is too long");
        }
        String::from_utf8(line).unwrap()
    }

    /// The descendant must stay blocked until this test writes a line. A shell
    /// that rejected the redirection prints `failed` and never prints `held`.
    fn assert_blocked_until_release(output: &mut PipeReader, gate: &mut HeldGate) {
        let mut poll = libc::pollfd {
            fd: output.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = loop {
            // SAFETY: one initialized pollfd. A zero timeout does not sleep.
            match unsafe { libc::poll(&mut poll, 1, 0) } {
                -1 if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => continue,
                ready => break ready,
            }
        };
        assert_eq!(
            ready, 0,
            "descendant wrote or closed stdout before the gate was released"
        );
        gate.release_line();
        assert_eq!(
            read_line(output).trim_end(),
            "held",
            "descendant must block on the gate until this test releases it"
        );
    }

    fn ready(pipe: &impl AsRawFd) {
        wait_readable(pipe.as_raw_fd(), Instant::now() + TEST_HANG_GUARD).unwrap();
    }

    /// Read end inherited above the descriptors dash can redirect. The child
    /// maps it to fd 3 before exec. The write end stays open so `read` blocks
    /// until `release_line`.
    struct HeldGate {
        read: OwnedFd,
        write: PipeWriter,
    }

    impl HeldGate {
        fn open() -> Self {
            let (reader, write) = io::pipe().unwrap();
            // SAFETY: F_DUPFD duplicates an open pipe at or above fd 10 and
            // leaves close-on-exec clear. The pre-exec setup maps that
            // descriptor to fd 3; the shell script never names this number.
            let dup = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_DUPFD, HELD_GATE_FLOOR) };
            assert!(
                dup >= HELD_GATE_FLOOR,
                "gate descriptor was not allocated above the shell limit"
            );
            drop(reader);
            Self {
                // SAFETY: F_DUPFD returned a fresh descriptor owned by this process.
                read: unsafe { OwnedFd::from_raw_fd(dup) },
                write,
            }
        }

        fn fd(&self) -> RawFd {
            self.read.as_raw_fd()
        }

        fn release_line(&mut self) {
            self.write.write_all(b"x\n").unwrap();
        }
    }
}
