#[test]
fn port_info_obeys_driver_length_and_name_offset() {
    assert_eq!(offset_of!(PortInfo, name), 7);
    assert_eq!(size_of::<PortInfo>(), 8);
    let mut buf = vec![0; 7];
    assert_eq!(port_name(&buf), None);
    buf.push(0);
    assert_eq!(port_name(&buf), Some([].as_slice()));
    buf.remove(7);
    buf.extend(PORT_NAME);
    buf.extend([0, 0, 0xa5]);
    assert_eq!(port_name(&buf), Some(PORT_NAME));
    buf[7] = b'O';
    assert_ne!(port_name(&buf), Some(PORT_NAME));
    buf[7] = b'o';
    let nul = 7 + PORT_NAME.len();
    buf[nul + 1] = 1;
    assert_eq!(port_name(&buf), None);
    buf.truncate(nul + 1);
    assert_eq!(port_name(&buf), None, "the only NUL would be padding");
    assert_eq!(port_name(&[0; 9]), None);
}

#[test]
fn stop_and_shutdown_are_idempotent_during_startup_and_running() {
    for initial in [Phase::Starting, Phase::Running] {
        for code in [SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN] {
            let mut phase = initial;
            let stop = event().unwrap();
            for (command, expected) in [
                (SERVICE_CONTROL_INTERROGATE, (NO_ERROR, false)),
                (u32::MAX, (ERROR_CALL_NOT_IMPLEMENTED, false)),
                (code, (NO_ERROR, true)),
                (code, (NO_ERROR, false)),
            ] {
                assert_eq!(on_control(&mut phase, command), expected);
                if expected.1 {
                    signal(&stop);
                }
            }
            assert_eq!(phase, Phase::Stopping);
            assert!(signaled(stop.as_handle(), 0).unwrap());
        }
    }
    assert_eq!(
        on_control(&mut Phase::Stopped, SERVICE_CONTROL_STOP),
        (NO_ERROR, false)
    );
}

fn request_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    write_frame(
        &mut bytes,
        &Request::Hello {
            version: 1,
            challenge: "0123456789abcdef0123456789abcdef".into(),
        },
    )
    .unwrap();
    write_frame(
        &mut bytes,
        &Request::RunScript {
            id: 1,
            script: "exit 7".into(),
            timeout_s: 1,
        },
    )
    .unwrap();
    bytes
}

#[test]
fn missing_execution_prerequisite_is_unavailable_on_wire() {
    let stop = Arc::new(event().unwrap());
    let retire = Cell::new(None);
    // An otherwise valid production-shaped profile under a conflicting
    // machine policy is never advertised or used.
    let root = TestRoot::new("policy");
    let mut policy = clean_policy();
    policy[0] = PolicyValue::Other;
    let profile = admit(test_profile(&root.0), &policy, |_| {
        Ok(ScriptOutcome::Exited {
            exit_code: SELF_TEST_SENTINEL,
        })
    })
    .unwrap();
    assert!(profile.is_none());
    let mut executor = Executor {
        profile,
        stop: &stop,
        retire: &retire,
        policy: clean_policy,
    };
    let mut wire = Vec::new();
    serve(request_bytes().as_slice(), &mut wire, &mut executor).unwrap();
    let mut wire = wire.as_slice();
    assert!(matches!(
        read_frame::<Response>(&mut wire).unwrap(),
        Some(Response::HelloAck {
            script_execution: ScriptExecution::Unavailable,
            ..
        })
    ));
    assert!(matches!(
        read_frame::<Response>(&mut wire).unwrap(),
        Some(Response::ScriptResult {
            status: ScriptStatus::Unavailable,
            exit_code: None,
            ..
        })
    ));
    assert!(wire.is_empty());
}

static POLICY_READS: AtomicU32 = AtomicU32::new(0);

/// Admission passed, then script block logging was enabled.
fn logging_enabled_after_admission() -> [PolicyValue; POLICY_VALUES.len()] {
    POLICY_READS.fetch_add(1, Ordering::SeqCst);
    let mut policy = clean_policy();
    let index = POLICY_VALUES
        .iter()
        .position(|(_, _, _, rule)| *rule == PolicyRule::ExplicitlyOff)
        .unwrap();
    policy[index] = PolicyValue::Dword(1);
    policy
}

#[test]
fn policy_change_after_admission_closes_each_request() {
    let stop = Arc::new(event().unwrap());
    let retire = Cell::new(None);
    let root = TestRoot::new("recheck");
    // An admitted production-shaped profile: execution is advertised.
    let profile = admit(test_profile(&root.0), &clean_policy(), |_| {
        Ok(ScriptOutcome::Exited {
            exit_code: SELF_TEST_SENTINEL,
        })
    })
    .unwrap();
    assert!(profile.is_some());
    let mut executor = Executor {
        profile,
        stop: &stop,
        retire: &retire,
        policy: logging_enabled_after_admission,
    };
    let before = POLICY_READS.load(Ordering::SeqCst);
    let mut wire = Vec::new();
    serve(request_bytes().as_slice(), &mut wire, &mut executor).unwrap();
    assert_eq!(executor.run_script("exit 7", 1), ScriptOutcome::Unavailable);
    assert_eq!(
        POLICY_READS.load(Ordering::SeqCst) - before,
        2,
        "read once per request"
    );
    assert_eq!(retire.get(), None);
    assert_eq!(root.entries(), 0, "no request directory was created");
    let mut wire = wire.as_slice();
    assert!(matches!(
        read_frame::<Response>(&mut wire).unwrap(),
        Some(Response::HelloAck {
            script_execution: ScriptExecution::Available,
            ..
        })
    ));
    assert!(matches!(
        read_frame::<Response>(&mut wire).unwrap(),
        Some(Response::ScriptResult {
            status: ScriptStatus::Unavailable,
            exit_code: None,
            ..
        })
    ));
    assert!(wire.is_empty());
}

struct FixtureCleanup {
    killed: Cell<bool>,
    empty_after_kill: bool,
}

impl Cleanup for FixtureCleanup {
    fn kill(&self) -> io::Result<()> {
        self.killed.set(true);
        Ok(())
    }

    fn signaled(&self, _: u32) -> io::Result<bool> {
        Ok(true)
    }

    fn active(&self) -> io::Result<u32> {
        Ok(u32::from(!(self.killed.get() && self.empty_after_kill)))
    }
}

#[test]
fn cleanup_requires_job_kill_even_when_the_main_process_already_exited() {
    let cleanup = FixtureCleanup {
        killed: Cell::new(false),
        empty_after_kill: true,
    };
    let result = ScriptOutcome::Exited { exit_code: 259 };
    assert_eq!(finish(&cleanup, Instant::now(), Ok(result)), Ok(result));
}

#[test]
fn cleanup_while_job_still_active_suppresses_the_wire_result() {
    struct WireExecutor<'a>(&'a Cell<Option<&'static str>>);
    impl ScriptExecutor for WireExecutor<'_> {
        fn script_execution(&self) -> ScriptExecution {
            ScriptExecution::Available
        }
        fn run_script(&mut self, _: &str, _: u32) -> ScriptOutcome {
            let cleanup = FixtureCleanup {
                killed: Cell::new(false),
                empty_after_kill: false,
            };
            record_outcome(
                finish(&cleanup, Instant::now(), Ok(ScriptOutcome::TimedOut)),
                self.0,
            )
        }
    }
    let (read, write) = stdin_pipe(4096, &current_user_sid()).unwrap();
    let stop = event().unwrap();
    let retire = Cell::new(None);
    let port = Port {
        handle: write,
        stop: &stop,
        retire: &retire,
        read_by: Cell::new(None),
        write_by: Cell::new(None),
    };
    assert!(
        serve(
            request_bytes().as_slice(),
            &port,
            &mut WireExecutor(&retire)
        )
        .is_err()
    );
    assert_eq!(retire.get(), Some(CLEANUP_UNKNOWN));
    drop(port);
    let mut read = File::from(read);
    assert!(matches!(
        read_frame::<Response>(&mut read).unwrap(),
        Some(Response::HelloAck { .. })
    ));
    assert!(read_frame::<Response>(&mut read).unwrap().is_none());
}

#[test]
fn stalled_spawn_has_a_deadline_and_cannot_deliver_a_result() {
    let stop = event().unwrap();
    let gate = Arc::new(event().unwrap());
    let entered = Arc::new(event().unwrap());
    let worker_gate = Arc::clone(&gate);
    let worker_entered = Arc::clone(&entered);
    // A zero-duration injected execution budget exercises the production
    // wait against a worker which cannot finish before the explicit release.
    let result = supervise(&stop, Instant::now(), Duration::ZERO, move || {
        signal(&worker_entered);
        assert!(
            signaled(
                worker_gate.as_handle(),
                u32::try_from(GUARD.as_millis()).expect("guard fits in u32")
            )
            .unwrap()
        );
        Prepared::NoChild(ScriptOutcome::Unavailable)
    });
    assert_eq!(result, Err(CLEANUP_UNKNOWN));
    assert!(
        signaled(
            entered.as_handle(),
            u32::try_from(GUARD.as_millis()).expect("guard fits in u32")
        )
        .unwrap()
    );
    signal(&gate);
}

#[test]
fn only_the_stdin_reader_is_inheritable() {
    use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT};

    let (reader, writer) = stdin_pipe(4096, &current_user_sid()).unwrap();
    let (server, client) = duplex_pipe();
    for (handle, inherits) in [
        (reader, true),
        (writer, false),
        (server, false),
        (client, false),
    ] {
        let mut flags = 0;
        // SAFETY: the owned handle and writable flags live through the call.
        succeeded(unsafe { GetHandleInformation(handle.as_raw_handle(), &raw mut flags) }).unwrap();
        assert_eq!(flags & HANDLE_FLAG_INHERIT != 0, inherits);
    }
}

#[test]
fn overlapped_input_timeout_and_stop_cancel_and_drain() {
    for cancel in [false, true] {
        let (_reader, writer) = stdin_pipe(1, &current_user_sid()).unwrap();
        let stop = event().unwrap();
        // The unconsumed pipe cannot admit a single write of this size.
        // Expiry or cancellation is injected only after WriteFile has
        // returned IO_PENDING, and the test asserts that it did. A preflight
        // Deadline without started I/O cannot pass.
        let deadline = if cancel {
            Instant::now() + GUARD
        } else {
            Instant::now() + Duration::from_millis(250)
        };
        let started = Cell::new(false);
        let result = transfer(
            &writer,
            &stop,
            Some(deadline),
            vec![1; 256 * 1024],
            |h, buf, len, ov| {
                // SAFETY: held, overdemanding write on a connected non-reading endpoint.
                let pending = unsafe { WriteFile(h, buf, len, null_mut(), ov) };
                assert_eq!(
                    succeeded(pending).unwrap_err().raw_os_error(),
                    Some(ERROR_IO_PENDING.cast_signed())
                );
                started.set(true);
                if cancel {
                    signal(&stop);
                } else {
                    // Let the deadline pass while the write is pending.
                    while Instant::now() < deadline {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
                unsafe { SetLastError(ERROR_IO_PENDING) };
                pending
            },
        );
        assert!(started.get(), "overlapped I/O started before expiry");
        if cancel {
            assert!(
                matches!(result, Err(TransferError::Cancelled)),
                "{result:?}"
            );
        } else {
            assert!(matches!(result, Err(TransferError::Deadline)), "{result:?}");
        }
    }
}

#[test]
fn idle_port_read_has_no_deadline_and_ends_on_stop() {
    let stop = Arc::new(event().unwrap());
    let (server, _client) = duplex_pipe();
    let reader_stop = Arc::clone(&stop);
    let worker = thread::spawn(move || {
        let retire = Cell::new(None);
        let port = Port {
            handle: server,
            stop: &reader_stop,
            retire: &retire,
            read_by: Cell::new(None),
            write_by: Cell::new(None),
        };
        let mut reader = &port;
        let mut buffer = [0u8; 8];
        let result = reader.read(&mut buffer).map_err(|error| error.kind());
        (result, retire.get())
    });
    // No frame has started, so the read has no deadline and stays pending.
    assert!(!signaled(worker.as_handle(), 300).unwrap());
    signal(&stop);
    assert!(
        signaled(
            worker.as_handle(),
            u32::try_from(GUARD.as_millis()).expect("guard fits in u32")
        )
        .unwrap()
    );
    let (result, retire) = worker.join().unwrap();
    assert_eq!(result, Err(io::ErrorKind::BrokenPipe));
    assert_eq!(retire, None, "a cancelled read is drained, not retired");
}

#[test]
fn ended_session_rediscovers_and_retire_fails_the_service() {
    let stop = event().unwrap();
    let discovered = Cell::new(0);
    let sessions = Cell::new(0);
    let result = serve_sessions(
        &stop,
        event().unwrap(),
        Duration::ZERO,
        || {
            discovered.set(discovered.get() + 1);
            event().map_err(|_| "fixture")
        },
        |_port| {
            sessions.set(sessions.get() + 1);
            if sessions.get() < 3 {
                Ok(())
            } else {
                Err(CLEANUP_UNKNOWN)
            }
        },
    );
    assert_eq!(result, Err(CLEANUP_UNKNOWN));
    assert_eq!((sessions.get(), discovered.get()), (3, 2));

    let live = event().unwrap();
    assert_eq!(
        serve_sessions(
            &live,
            event().unwrap(),
            Duration::ZERO,
            || Err("serial discovery deadline"),
            |_| Ok(()),
        ),
        Err("serial discovery deadline")
    );

    signal(&stop);
    assert_eq!(
        serve_sessions(
            &stop,
            event().unwrap(),
            Duration::ZERO,
            || panic!("no rediscovery after cancellation"),
            |_| Ok(()),
        ),
        Ok(())
    );
}

#[test]
fn overlapped_failed_submission_preserves_the_pipe_error() {
    let (_reader, writer) = stdin_pipe(16, &current_user_sid()).unwrap();
    let stop = event().unwrap();
    // The connected writer was opened exclusively for writing. ReadFile
    // must reject it during submission and preserve the native error.
    let result = overlapped::read(&writer, &stop, Some(Instant::now() + GUARD), 1);
    let Err(TransferError::Os(error)) = result else {
        panic!("expected a failed pipe submission, got {result:?}");
    };
    assert_eq!(
        error.raw_os_error(),
        Some(ERROR_ACCESS_DENIED.cast_signed())
    );
}
