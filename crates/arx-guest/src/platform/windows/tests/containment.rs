#[test]
fn bounded_steps_never_outlive_their_budget() {
    let stop = event().unwrap();
    let far = Instant::now() + GUARD;
    assert!(matches!(
        bounded(&stop, far, Duration::ZERO, far, || 5),
        Bounded::Done(5)
    ));
    let latch = Arc::new(event().unwrap());
    let held = Arc::clone(&latch);
    let started = Instant::now();
    let soon = Instant::now() + Duration::from_millis(50);
    let result = bounded(&stop, soon, Duration::ZERO, soon, move || {
        signaled(
            held.as_handle(),
            u32::try_from(GUARD.as_millis()).expect("guard fits in u32"),
        )
    });
    assert!(matches!(result, Bounded::Missed));
    assert!(
        started.elapsed() < GUARD / 2,
        "a missed step is not awaited"
    );
    signal(&latch);
    // Cancellation waits only for the grace period, not until `by`.
    let cancelled = event().unwrap();
    signal(&cancelled);
    let latch = Arc::new(event().unwrap());
    let held = Arc::clone(&latch);
    let started = Instant::now();
    let far = Instant::now() + GUARD;
    let result = bounded(&cancelled, far, Duration::from_millis(50), far, move || {
        signaled(
            held.as_handle(),
            u32::try_from(GUARD.as_millis()).expect("guard fits in u32"),
        )
    });
    assert!(matches!(result, Bounded::Missed));
    assert!(started.elapsed() < GUARD / 2);
    signal(&latch);
}

#[test]
fn cancellation_grace_never_passes_the_absolute_limit() {
    let now = Instant::now();
    let limit = now + Duration::from_secs(3);
    assert_eq!(
        cancel_deadline(now, Duration::from_secs(1), limit),
        now + Duration::from_secs(1)
    );
    assert_eq!(cancel_deadline(now, Duration::from_secs(5), limit), limit);
    assert_eq!(cancel_deadline(limit, Duration::from_secs(1), limit), limit);
    assert_eq!(cancel_deadline(now, Duration::MAX, limit), limit);
}

#[test]
fn late_cancellation_cannot_extend_workspace_removal() {
    let root = TestRoot::new("late");
    let profile = Arc::new(test_profile(&root.0));
    let stop = Arc::new(event().unwrap());
    let (workspace, _command) =
        prepare_workspace(&profile, &stop, Instant::now() + GUARD, Workspace::create)
            .unwrap()
            .unwrap();
    let latch = Arc::new(event().unwrap());
    let held = Arc::clone(&latch);
    let canceller_stop = Arc::clone(&stop);
    // Stop arrives late: after 300 ms of a 500 ms removal allowance. A grace
    // period restarted at that point (2 s) would end near 2.3 s.
    let canceller = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        signal(&canceller_stop);
    });
    let started = Instant::now();
    let removal = remove_workspace(
        &stop,
        workspace,
        started + Duration::from_millis(500),
        move |workspace| {
            signaled(
                held.as_handle(),
                u32::try_from(GUARD.as_millis()).expect("guard fits in u32"),
            )
            .unwrap();
            workspace.remove()
        },
    );
    let elapsed = started.elapsed();
    canceller.join().unwrap();
    signal(&latch);
    assert_eq!(removal, Err(WORKSPACE_UNKNOWN));
    assert!(
        elapsed < Duration::from_millis(1200),
        "removal ended at {elapsed:?}, past its absolute deadline"
    );
}

#[test]
fn stalled_workspace_setup_and_removal_retire_within_budget() {
    let root = TestRoot::new("stall");
    let profile = Arc::new(test_profile(&root.0));
    let stop = event().unwrap();
    let latch = Arc::new(event().unwrap());

    let held = Arc::clone(&latch);
    let started = Instant::now();
    let setup = prepare_workspace(
        &profile,
        &stop,
        Instant::now() + Duration::from_millis(50),
        move |_| {
            signaled(
                held.as_handle(),
                u32::try_from(GUARD.as_millis()).expect("guard fits in u32"),
            )
            .unwrap();
            Err(CreateError::Failed)
        },
    );
    assert_eq!(setup.err(), Some(WORKSPACE_UNKNOWN));
    assert!(started.elapsed() < GUARD / 2);

    let failed = prepare_workspace(&profile, &stop, Instant::now() + GUARD, |_| {
        Err(CreateError::Failed)
    });
    assert!(matches!(failed, Ok(None)), "failed setup is LaunchFailed");
    // A created directory whose rollback could not be proven retires.
    let leaked = prepare_workspace(&profile, &stop, Instant::now() + GUARD, |_| {
        Err(CreateError::Leaked)
    });
    assert_eq!(leaked.err(), Some(WORKSPACE_UNKNOWN));

    let (workspace, _command) =
        prepare_workspace(&profile, &stop, Instant::now() + GUARD, Workspace::create)
            .unwrap()
            .unwrap();
    let held = Arc::clone(&latch);
    let started = Instant::now();
    let removal = remove_workspace(
        &stop,
        workspace,
        Instant::now() + Duration::from_millis(50),
        move |workspace| {
            signaled(
                held.as_handle(),
                u32::try_from(GUARD.as_millis()).expect("guard fits in u32"),
            )
            .unwrap();
            workspace.remove()
        },
    );
    assert_eq!(removal, Err(WORKSPACE_UNKNOWN));
    assert!(started.elapsed() < GUARD / 2);
    signal(&latch);

    let (workspace, _command) =
        prepare_workspace(&profile, &stop, Instant::now() + GUARD, Workspace::create)
            .unwrap()
            .unwrap();
    assert_eq!(
        remove_workspace(&stop, workspace, Instant::now() + GUARD, Workspace::remove),
        Ok(())
    );
}

#[test]
fn authority_must_be_a_system_integrity_default_token() {
    assert!(authority_integrity_ok(0x4000));
    for rid in [0x0000, 0x1000, 0x2000, 0x2100, 0x3000, 0x5000] {
        assert!(!authority_integrity_ok(rid), "{rid:#x}");
    }
    assert!(elevation_type_ok(1));
    assert!(!elevation_type_ok(2), "full half of a split token");
    assert!(!elevation_type_ok(3), "limited half of a split token");
}

#[test]
fn only_refused_access_or_privilege_means_unavailable() {
    let error = |code: u32| io::Error::from_raw_os_error(code.cast_signed());
    for code in [ERROR_ACCESS_DENIED, ERROR_PRIVILEGE_NOT_HELD] {
        assert_eq!(
            SpawnError::JobAttribute(error(code)).outcome(),
            ScriptOutcome::Unavailable
        );
        assert_eq!(
            SpawnError::Creation(error(code)).outcome(),
            ScriptOutcome::Unavailable
        );
        assert_eq!(
            SpawnError::Setup(error(code)).outcome(),
            ScriptOutcome::LaunchFailed
        );
    }
    for code in [
        ERROR_INVALID_PARAMETER,
        ERROR_NOT_SUPPORTED,
        ERROR_BAD_TOKEN_TYPE,
        ERROR_EXE_MACHINE_TYPE_MISMATCH,
        ERROR_FILE_NOT_FOUND,
    ] {
        for spawn in [
            SpawnError::JobAttribute(error(code)),
            SpawnError::Creation(error(code)),
            SpawnError::Setup(error(code)),
        ] {
            assert_eq!(spawn.outcome(), ScriptOutcome::LaunchFailed, "{code}");
        }
    }
}

#[derive(Debug)]
#[allow(dead_code)] // Fields are read through Debug in the failure message.
enum TokenStep {
    OpenSource(io::Error),
    Restrict(io::Error),
    Shape(io::Error),
    DuplicateProbe(io::Error),
    Descriptor(io::Error),
    AccessCheck(&'static str, io::Error),
    Expectation(&'static str, u32),
}

const EVENT_MAPPING: GENERIC_MAPPING = GENERIC_MAPPING {
    GenericRead: 0x0002_0001,
    GenericWrite: 0x0002_0002,
    GenericExecute: 0x0012_0000,
    GenericAll: 0x001f_0003,
};

/// ADR 0059: write access is decided by MIC no-write-up and deny-only
/// groups. Each pair of descriptors differs only by the relevant grant:
/// the Low label, or the grantee. Owner SYSTEM avoids implicit owner rights.
#[test]
fn script_token_write_access_is_decided_by_label_and_deny_only_groups() {
    fn run() -> Result<(), TokenStep> {
        let source = open_token(TokenSource::CurrentProcess, TOKEN_SOURCE_ACCESS)
            .map_err(TokenStep::OpenSource)?;
        let token = restrict_token(&source, &[]).map_err(TokenStep::Restrict)?;
        verify_restrictions(&token).map_err(TokenStep::Shape)?;
        let user = token_user_string(&token).map_err(TokenStep::Shape)?;
        let probe = impersonation_token(&token).map_err(TokenStep::DuplicateProbe)?;
        let rights = |name: &'static str, sddl: String| -> Result<u32, TokenStep> {
            let descriptor = Descriptor::from_sddl(&sddl).map_err(TokenStep::Descriptor)?;
            descriptor
                .allowed(&probe, EVENT_MAPPING)
                .map_err(|error| TokenStep::AccessCheck(name, error))
        };
        let expect = |what: &'static str, ok: bool, value: u32| {
            if ok {
                Ok(())
            } else {
                Err(TokenStep::Expectation(what, value))
            }
        };
        let grant = format!("O:SYG:SYD:P(A;;0x1f0003;;;{user})");
        let low = rights("low", format!("{grant}S:(ML;;NW;;;LW)"))?;
        let medium = rights("medium", grant)?;
        let admins = rights(
            "admins",
            "O:SYG:SYD:P(A;;0x1f0003;;;BA)S:(ML;;NW;;;LW)".to_owned(),
        )?;
        expect("Low object grants modify", low == 0x001f_0003, low)?;
        expect(
            "Medium object stays readable",
            medium & (READ_CONTROL | SYNCHRONIZE) == READ_CONTROL | SYNCHRONIZE,
            medium,
        )?;
        expect(
            "no write up to a Medium object",
            medium & (EVENT_MODIFY_STATE | DELETE | WRITE_DAC | WRITE_OWNER) == 0,
            medium,
        )?;
        expect(
            "deny-only Administrators grant nothing",
            admins == 0,
            admins,
        )
    }
    if let Err(step) = run() {
        panic!("script token step failed: {step:?}");
    }
}

#[test]
fn script_token_has_no_privileges_and_a_fixed_default_dacl() {
    let source = open_token(TokenSource::CurrentProcess, TOKEN_SOURCE_ACCESS).unwrap();
    let token = restrict_token(&source, &[]).unwrap();
    let privileges = token_buffer(&token, TokenBufferClass::Privileges).unwrap();
    assert!(privilege_entries(&privileges).unwrap().is_empty());
    verify_default_dacl(&token).unwrap();
    // ADR 0059 group policy: broad groups keep their ordinary read grants.
    // Only administrator-type and service groups become deny-only.
    assert!(
        token_owner_is_user(&token).unwrap(),
        "objects are owned by the user"
    );
    for kind in [WinBuiltinUsersSid, WinAuthenticatedUserSid, WinWorldSid] {
        assert!(!DENY_ONLY_GROUPS.contains(&kind));
        let group = sid(kind).unwrap();
        let before = group_attributes(&source, &group).unwrap();
        let after = group_attributes(&token, &group).unwrap();
        if let Some(flags) = before.filter(|flags| flags & GROUP_ENABLED != 0) {
            assert_eq!(after, Some(flags), "group {kind} unchanged");
        }
    }
    assert_eq!(
        default_dacl_sddl("S-1-5-19"),
        "D:(A;;GA;;;SY)(A;;GA;;;S-1-5-19)"
    );
}

const FIXTURE: &str = "platform::windows::tests::job_fixture_process";
const JOB_MODE: &str = "ARX_GUEST_JOB_TEST_MODE";
const JOB_READY: &str = "ARX_GUEST_JOB_TEST_READY";
const JOB_SENTINEL: &str = "ARX_GUEST_JOB_TEST_SENTINEL";
const PROBE_ALLOWED: &str = "ARX_GUEST_PROBE_ALLOWED";
const PROBE_DENIED: &str = "ARX_GUEST_PROBE_DENIED";
const FIXTURE_EXIT: &str = "ARX_GUEST_FIXTURE_EXIT";
/// 0x40 | allowed create succeeded | Medium create denied | seeded read succeeded.
const PROBE_PASSED: u32 = 0x47;

fn fixture_command(env: &[(&str, String)]) -> CommandLine {
    let (windows, system) = system_paths().unwrap();
    let exe = std::env::current_exe().unwrap();
    let env_block = env
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .chain([format!("SystemRoot={}", windows.display())])
        .flat_map(|value| wide(&value))
        .chain([0])
        .collect();
    CommandLine {
        application: wide_path(&exe).unwrap(),
        command: wide(&format!(
            "\"{}\" --exact {FIXTURE} --nocapture",
            exe.display()
        )),
        env: env_block,
        cwd: wide_path(&system).unwrap(),
    }
}

fn run_restricted_fixture(
    profile: &Arc<Profile>,
    command: CommandLine,
) -> Result<ScriptOutcome, &'static str> {
    let stop = Arc::new(event().unwrap());
    let worker_stop = Arc::clone(&stop);
    let worker_profile = Arc::clone(profile);
    let deadline = Instant::now() + GUARD;
    supervise(&stop, deadline, CLEANUP_BUDGET, move || {
        let profile = worker_profile;
        prepare(
            &command,
            Identity::Restricted(&profile.token),
            &profile.launcher.pipe_client,
            b"fixture".to_vec(),
            &worker_stop,
            deadline,
            |child| profile.verify_child(child),
        )
    })
}

/// The production spawn path: `CreateProcessAsUserW` with the script token,
/// the creation-time Job and child-token verification before resume. A
/// missing default DACL fails here with 0xC0000142. No skip: an unsupported
/// runner fails this test.
#[test]
fn restricted_child_starts_in_the_job_and_cannot_write_up() {
    let root = TestRoot::new("probe");
    let profile = Arc::new(test_profile(&root.0));
    let allowed = Workspace::create(&profile.launcher).unwrap();
    let denied = root.0.join("denied");
    std::fs::create_dir(&denied).unwrap();
    std::fs::write(denied.join("seeded"), b"seed").unwrap();
    let command = fixture_command(&[
        (JOB_MODE, "probe".to_owned()),
        (PROBE_ALLOWED, allowed.path().display().to_string()),
        (PROBE_DENIED, denied.display().to_string()),
    ]);
    assert_eq!(
        run_restricted_fixture(&profile, command),
        Ok(ScriptOutcome::Exited {
            exit_code: PROBE_PASSED
        })
    );
    assert!(allowed.path().join("created").exists());
    assert!(!denied.join("created").exists());
    allowed.remove().unwrap();
    for code in [259, 0x8000_0000] {
        let command = fixture_command(&[
            (JOB_MODE, "exit".to_owned()),
            (FIXTURE_EXIT, code.to_string()),
        ]);
        assert_eq!(
            run_restricted_fixture(&profile, command),
            Ok(ScriptOutcome::Exited { exit_code: code })
        );
    }
}

#[test]
#[allow(clippy::zombie_processes)] // The supervising test waits on the contained descendant.
fn job_fixture_process() {
    let Ok(mode) = std::env::var(JOB_MODE) else {
        return;
    };
    if mode == "probe" {
        let allowed = PathBuf::from(std::env::var(PROBE_ALLOWED).unwrap());
        let denied = PathBuf::from(std::env::var(PROBE_DENIED).unwrap());
        let mut bits = 0x40;
        if File::create(allowed.join("created")).is_ok() {
            bits |= 1;
        }
        if File::create(denied.join("created")).is_err() {
            bits |= 2;
        }
        if std::fs::read(denied.join("seeded")).is_ok_and(|bytes| bytes == b"seed") {
            bits |= 4;
        }
        std::process::exit(bits);
    }
    if mode == "exit" {
        let code: u32 = std::env::var(FIXTURE_EXIT).unwrap().parse().unwrap();
        std::process::exit(code.cast_signed());
    }
    if mode == "parent" {
        let out_of_list: usize = std::env::var(JOB_SENTINEL).unwrap().parse().unwrap();
        // SAFETY: exercise whether this inherited numeric value can signal
        // the sentinel. The owning test holds and checks the real event.
        unsafe { SetEvent(out_of_list as HANDLE) };
        let _descendant = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", FIXTURE, "--nocapture"])
            .env(JOB_MODE, "descendant")
            .spawn()
            .unwrap();
    } else {
        assert_eq!(mode, "descendant");
        let ready = open_signal_event(&std::env::var(JOB_READY).unwrap());
        signal(&ready);
        let parked = event().unwrap();
        assert!(
            !signaled(
                parked.as_handle(),
                u32::try_from(GUARD.as_millis()).expect("guard fits in u32")
            )
            .unwrap()
        );
    }
}

fn fixture_launch(job: &Job) -> Option<(Child, OwnedHandle, OwnedHandle)> {
    // A per-process serial keeps concurrent fixtures apart without reusing a
    // recycled thread ID.
    static SERIAL: AtomicU32 = AtomicU32::new(0);
    let name = format!(
        r"Local\arx-guest-job-test-{}-{}",
        std::process::id(),
        SERIAL.fetch_add(1, Ordering::Relaxed)
    );
    let ready = create_event(Some(&name), HandleInheritance::Disabled).unwrap();
    let sentinel = create_event(None, HandleInheritance::Enabled).unwrap();
    let command = fixture_command(&[
        (JOB_MODE, "parent".to_owned()),
        (JOB_READY, name),
        (
            JOB_SENTINEL,
            (sentinel.as_raw_handle() as usize).to_string(),
        ),
    ]);
    let (input, _writer) = stdin_pipe(4096, &current_user_sid()).unwrap();
    let outcome = create_suspended(
        job,
        &input,
        &null_output().unwrap(),
        &command,
        Identity::TestCurrent,
    );
    let child = match outcome {
        Ok(child) => child,
        Err(SpawnError::JobAttribute(error))
            if error.raw_os_error() == Some(ERROR_ACCESS_DENIED.cast_signed())
                && !std::env::var("CI").is_ok_and(|value| value.eq_ignore_ascii_case("true")) =>
        {
            println!("typed skip: creation-time Job attribute denied ({ERROR_ACCESS_DENIED})");
            return None;
        }
        Err(error) => panic!("required Job fixture creation failed: {error:?}"),
    };
    assert!(job.contains(&child.process).unwrap());
    assert_eq!(job.active().unwrap(), 1);
    assert_eq!(child.resume(), 1);
    assert!(
        signaled(
            child.process.as_handle(),
            u32::try_from(GUARD.as_millis()).expect("guard fits in u32")
        )
        .unwrap()
    );
    assert_eq!(exit_code(&child.process).unwrap(), 0);
    assert!(
        signaled(
            ready.as_handle(),
            u32::try_from(GUARD.as_millis()).expect("guard fits in u32")
        )
        .unwrap()
    );
    assert!(!signaled(sentinel.as_handle(), 0).unwrap());
    Some((child, ready, sentinel))
}

/// The process IDs a `JOBOBJECT_BASIC_PROCESS_ID_LIST` reports, read by
/// checked offsets from its aligned storage. A count beyond the storage is
/// refused rather than read past the buffer.
fn job_process_ids(list: &[usize]) -> io::Result<&[usize]> {
    const COUNT: usize = offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, NumberOfProcessIdsInList);
    const IDS: usize = offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList);
    const {
        assert!(IDS.is_multiple_of(size_of::<usize>()));
        assert!(COUNT + size_of::<u32>() <= IDS);
    }
    let header: Vec<u8> = list
        .get(..IDS / size_of::<usize>())
        .ok_or_else(refused)?
        .iter()
        .flat_map(|word| word.to_ne_bytes())
        .collect();
    let count = header
        .get(COUNT..COUNT + size_of::<u32>())
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_ne_bytes)
        .ok_or_else(refused)?;
    let count = usize::try_from(count).map_err(|_| refused())?;
    list.get(IDS / size_of::<usize>()..)
        .and_then(|ids| ids.get(..count))
        .ok_or_else(refused)
}

#[test]
fn job_process_ids_are_bounded_by_the_reported_count_and_storage() {
    let words = |count: u32, ids: [usize; 2]| {
        let mut header = [0u8; size_of::<usize>()];
        let at = offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, NumberOfProcessIdsInList);
        header[at..at + 4].copy_from_slice(&count.to_ne_bytes());
        [usize::from_ne_bytes(header), ids[0], ids[1]]
    };
    assert_eq!(job_process_ids(&words(0, [7, 9])).unwrap(), &[] as &[usize]);
    assert_eq!(job_process_ids(&words(1, [7, 9])).unwrap(), &[7]);
    assert_eq!(job_process_ids(&words(2, [7, 9])).unwrap(), &[7, 9]);
    assert_eq!(
        job_process_ids(&words(3, [7, 9])).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        job_process_ids(&words(u32::MAX, [7, 9]))
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(job_process_ids(&[]).is_err());
}

fn held_descendant(job: &Job, parent: &Child) -> OwnedHandle {
    let mut list = [0usize; 4];
    // The storage fits the header and both known PIDs. A signaled parent can
    // remain in the accounting list while the kernel finalizes it.
    job.query(JobQuery::ProcessIds(&mut list)).unwrap();
    let pids = job_process_ids(&list).unwrap();
    assert!((1..=2).contains(&pids.len()));
    let parent_id = parent.id() as usize;
    assert_ne!(parent_id, 0);
    let pid = u32::try_from(
        *pids
            .iter()
            .find(|&&pid| pid != parent_id)
            .expect("descendant in Job"),
    )
    .expect("pid fits in u32");
    let process = open_process(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, pid).unwrap();
    assert!(job.contains(&process).unwrap());
    assert!(!signaled(process.as_handle(), 0).unwrap());
    process
}

#[test]
fn native_job_cleanup_kills_descendant_and_observes_zero_active() {
    let job = Job::new().unwrap();
    job.verify_limits().unwrap();
    let Some((child, _ready, _sentinel)) = fixture_launch(&job) else {
        return;
    };
    let descendant = held_descendant(&job, &child);
    let result = finish(
        &Contained {
            job: &job,
            process: &child.process,
        },
        Instant::now() + CLEANUP_BUDGET,
        Ok(ScriptOutcome::Exited { exit_code: 0 }),
    );
    assert_eq!(result, Ok(ScriptOutcome::Exited { exit_code: 0 }));
    assert_eq!(job.active().unwrap(), 0);
    assert!(
        signaled(
            descendant.as_handle(),
            u32::try_from(GUARD.as_millis()).expect("guard fits in u32")
        )
        .unwrap()
    );
}

#[test]
fn native_job_kill_on_close_terminates_descendant_with_process_handle_held() {
    let job = Job::new().unwrap();
    let Some((child, _ready, _sentinel)) = fixture_launch(&job) else {
        return;
    };
    let descendant = held_descendant(&job, &child);
    drop(job);
    assert!(
        signaled(
            descendant.as_handle(),
            u32::try_from(GUARD.as_millis()).expect("guard fits in u32")
        )
        .unwrap()
    );
}

#[test]
fn absolute_deadline_keeps_a_late_ready_child_suspended() {
    let (windows, system) = system_paths().unwrap();
    let command = CommandLine::powershell(&windows, &system, &system).unwrap();
    let job = Job::new().unwrap();
    let stop = event().unwrap();
    let (reader, _writer) = stdin_pipe(4096, &current_user_sid()).unwrap();
    let child = create_suspended(
        &job,
        &reader,
        &null_output().unwrap(),
        &command,
        Identity::TestCurrent,
    )
    .unwrap();
    assert_eq!(
        finish_prepared(
            Prepared::Child {
                job,
                child,
                input: Ok(()),
                qualified: true
            },
            &stop,
            Instant::now(),
            None
        ),
        Ok(ScriptOutcome::TimedOut)
    );
}
