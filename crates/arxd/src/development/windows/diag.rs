#[cfg(test)]
mod diag {
    use super::Reason;
    use std::cell::RefCell;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Stage {
        DaemonTokenOpen,
        DaemonTokenInfo,
        ChildTokenOpen,
        ChildTokenInfo,
        PipeOutCreate,
        PipeErrCreate,
        PipeOutNoinherit,
        PipeErrNoinherit,
        JobCreate,
        JobLimits,
        JobUi,
        NulOpen,
        AttrSize,
        AttrInit,
        AttrUpdate,
        CreateProcess,
        AssignJob,
        Resume,
        LoopOutPeek,
        LoopErrPeek,
        LoopOutRead,
        LoopErrRead,
        FinalOutPeek,
        FinalErrPeek,
        FinalOutRead,
        FinalErrRead,
        Wait,
        ExitCode,
    }
    impl Stage {
        pub const ALL: [Self; 28] = [
            Self::DaemonTokenOpen,
            Self::DaemonTokenInfo,
            Self::ChildTokenOpen,
            Self::ChildTokenInfo,
            Self::PipeOutCreate,
            Self::PipeErrCreate,
            Self::PipeOutNoinherit,
            Self::PipeErrNoinherit,
            Self::JobCreate,
            Self::JobLimits,
            Self::JobUi,
            Self::NulOpen,
            Self::AttrSize,
            Self::AttrInit,
            Self::AttrUpdate,
            Self::CreateProcess,
            Self::AssignJob,
            Self::Resume,
            Self::LoopOutPeek,
            Self::LoopErrPeek,
            Self::LoopOutRead,
            Self::LoopErrRead,
            Self::FinalOutPeek,
            Self::FinalErrPeek,
            Self::FinalOutRead,
            Self::FinalErrRead,
            Self::Wait,
            Self::ExitCode,
        ];
        pub fn label(self) -> &'static str {
            match self {
                Self::DaemonTokenOpen => "daemon_token_open",
                Self::DaemonTokenInfo => "daemon_token_info",
                Self::ChildTokenOpen => "child_token_open",
                Self::ChildTokenInfo => "child_token_info",
                Self::PipeOutCreate => "pipe_out_create",
                Self::PipeErrCreate => "pipe_err_create",
                Self::PipeOutNoinherit => "pipe_out_noinherit",
                Self::PipeErrNoinherit => "pipe_err_noinherit",
                Self::JobCreate => "job_create",
                Self::JobLimits => "job_limits",
                Self::JobUi => "job_ui",
                Self::NulOpen => "nul_open",
                Self::AttrSize => "attr_size",
                Self::AttrInit => "attr_init",
                Self::AttrUpdate => "attr_update",
                Self::CreateProcess => "create_process",
                Self::AssignJob => "assign_job",
                Self::Resume => "resume",
                Self::LoopOutPeek => "loop_out_peek",
                Self::LoopErrPeek => "loop_err_peek",
                Self::LoopOutRead => "loop_out_read",
                Self::LoopErrRead => "loop_err_read",
                Self::FinalOutPeek => "final_out_peek",
                Self::FinalErrPeek => "final_err_peek",
                Self::FinalOutRead => "final_out_read",
                Self::FinalErrRead => "final_err_read",
                Self::Wait => "wait",
                Self::ExitCode => "exit_code",
            }
        }
    }
    #[derive(Clone, Copy)]
    pub enum Context {
        SlotReuse,
        Unduplicable,
        Tree,
        Overflow,
        Handles,
        Cancel,
        Shutdown,
        Fresh,
        Fail,
        Echo,
        Cwd,
        Direct,
        Leak,
    }
    impl Context {
        fn label(self) -> &'static str {
            match self {
                Self::SlotReuse => "slot_reuse",
                Self::Unduplicable => "unduplicable",
                Self::Tree => "tree",
                Self::Overflow => "overflow",
                Self::Handles => "handles",
                Self::Cancel => "cancel",
                Self::Shutdown => "shutdown",
                Self::Fresh => "fresh",
                Self::Fail => "fail",
                Self::Echo => "echo",
                Self::Cwd => "cwd",
                Self::Direct => "direct",
                Self::Leak => "leak",
            }
        }
    }
    #[derive(Clone, Copy)]
    pub enum Role {
        Daemon,
        Child,
        Out,
        Err,
        LoopOut,
        LoopErr,
        FinalOut,
        FinalErr,
    }
    #[derive(Clone, Copy)]
    pub enum Op {
        TokenOpen,
        TokenInfo,
        PipeCreate,
        PipeNoinherit,
        Peek,
        Read,
    }
    pub fn resolve(role: Role, op: Op) -> Stage {
        use {Op::*, Role::*};
        match (role, op) {
            (Daemon, TokenOpen) => Stage::DaemonTokenOpen,
            (Daemon, TokenInfo) => Stage::DaemonTokenInfo,
            (Child, TokenOpen) => Stage::ChildTokenOpen,
            (Child, TokenInfo) => Stage::ChildTokenInfo,
            (Out, PipeCreate) => Stage::PipeOutCreate,
            (Err, PipeCreate) => Stage::PipeErrCreate,
            (Out, PipeNoinherit) => Stage::PipeOutNoinherit,
            (Err, PipeNoinherit) => Stage::PipeErrNoinherit,
            (LoopOut, Peek) => Stage::LoopOutPeek,
            (LoopOut, Read) => Stage::LoopOutRead,
            (LoopErr, Peek) => Stage::LoopErrPeek,
            (LoopErr, Read) => Stage::LoopErrRead,
            (FinalOut, Peek) => Stage::FinalOutPeek,
            (FinalOut, Read) => Stage::FinalOutRead,
            (FinalErr, Peek) => Stage::FinalErrPeek,
            (FinalErr, Read) => Stage::FinalErrRead,
            _ => panic!("invalid diagnostic role"),
        }
    }
    #[derive(Clone, Copy, Default)]
    pub struct Record {
        pub stage: Option<Stage>,
        pub error: Option<u32>,
        pub valid: bool,
        pub wait: Option<u32>,
        pub ms: Option<u64>,
        pub out: Option<u64>,
        pub err: Option<u64>,
        pub pass: Option<u32>,
        pub handles: Option<u32>,
        pub child_wait: Option<u32>,
        pub child_code: Option<u32>,
        pub active: Option<u32>,
        pub total: Option<u32>,
        pub terminated: Option<u32>,
        pub violation: Option<u32>,
    }
    #[derive(Default)]
    struct State {
        scoped: bool,
        running: bool,
        armed: Option<(Stage, u32)>,
        captured: Option<Record>,
        pending: Option<Stage>,
        role: Option<Role>,
        // Borrowed handles are excluded from Record and formatting.
        process: usize,
        job: usize,
        out: Option<u64>,
        err: Option<u64>,
        pass: Option<u32>,
        calls: u32,
        consumed: u32,
        resumes: u32,
    }
    thread_local! { static STATE: RefCell<State> = RefCell::new(State::default()); }
    pub struct Scope(std::marker::PhantomData<std::rc::Rc<()>>);
    impl Scope {
        pub fn enter() -> Self {
            STATE.with(|s| {
                let mut s = s.borrow_mut();
                assert!(!s.scoped && !s.running, "nested diagnostic scope");
                *s = State {
                    scoped: true,
                    ..State::default()
                };
            });
            Self(std::marker::PhantomData)
        }
    }
    impl Drop for Scope {
        fn drop(&mut self) {
            STATE.with(|s| *s.borrow_mut() = State::default());
        }
    }
    #[derive(Clone, Copy)]
    pub struct Observation {
        pub record: Option<Record>,
        pub create_calls: u32,
        pub consumed: u32,
        pub resume_calls: u32,
    }
    // Future replay callers must arm and invoke directly inside this closure,
    // not call run_ok (which owns a separate, non-nestable Scope).
    // Copy the bounded result before the owning Scope resets all TLS on drop.
    pub fn observe<T>(f: impl FnOnce() -> T) -> (T, Observation) {
        let _scope = Scope::enter();
        let result = f();
        let observation = Observation {
            record: record(),
            create_calls: create_calls(),
            consumed: STATE.with(|s| s.borrow().consumed),
            resume_calls: STATE.with(|s| s.borrow().resumes),
        };
        (result, observation)
    }
    pub struct Invocation(std::marker::PhantomData<std::rc::Rc<()>>);
    impl Invocation {
        pub fn enter() -> Self {
            STATE.with(|s| {
                let mut s = s.borrow_mut();
                assert!(!s.running, "reentrant diagnostic invocation");
                s.running = true;
                s.captured = None;
                s.pending = None;
                s.role = None;
                s.process = 0;
                s.job = 0;
                s.out = None;
                s.err = None;
                s.pass = None;
                s.calls = 0;
                s.consumed = 0;
                s.resumes = 0;
            });
            Self(std::marker::PhantomData)
        }
    }
    impl Drop for Invocation {
        fn drop(&mut self) {
            STATE.with(|s| {
                let mut s = s.borrow_mut();
                if s.scoped {
                    s.running = false;
                    s.pending = None;
                    s.role = None;
                    s.process = 0;
                    s.job = 0;
                    s.armed = None;
                } else {
                    *s = State::default();
                }
            });
        }
    }
    #[allow(dead_code)] // Future separately authorized replay only; no native replay tests here.
    pub fn arm(stage: Stage, error: u32) {
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            assert!(s.scoped && !s.running);
            s.armed = Some((stage, error));
        });
    }
    pub fn role(role: Role) {
        STATE.with(|s| s.borrow_mut().role = Some(role));
    }
    pub fn operation(op: Op) -> Stage {
        STATE.with(|s| resolve(s.borrow().role.expect("diagnostic role"), op))
    }
    pub fn stage(stage: Stage) -> Option<u32> {
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.pending = Some(stage);
            if s.running && s.armed.is_some_and(|a| a.0 == stage) {
                s.armed.take().map(|a| {
                    s.consumed += 1;
                    a.1
                })
            } else {
                None
            }
        })
    }
    // Synthetic metadata models the selected failure, never an actual API result.
    // Attr-size is a size predicate, so its last-error observation is invalid.
    // Wait models WAIT_FAILED exclusively, making last-error valid in that case.
    pub fn capture_injected(stage: Stage, error: u32) -> bool {
        if error == 109
            && matches!(
                stage,
                Stage::LoopOutPeek
                    | Stage::LoopErrPeek
                    | Stage::FinalOutPeek
                    | Stage::FinalErrPeek
                    | Stage::LoopOutRead
                    | Stage::LoopErrRead
                    | Stage::FinalOutRead
                    | Stage::FinalErrRead
            )
        {
            return false;
        }
        let valid = stage != Stage::AttrSize;
        let wait = (stage == Stage::Wait).then_some(u32::MAX); // WAIT_FAILED
        capture(|| error, valid, wait);
        true
    }
    pub fn handles(process: usize, job: usize) {
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.process = process;
            s.job = job;
        });
    }
    pub fn borrowed() -> (usize, usize) {
        STATE.with(|s| {
            let s = s.borrow();
            (s.process, s.job)
        })
    }
    pub fn totals(out: u64, err: u64, pass: Option<u32>) {
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.out = Some(out);
            s.err = Some(err);
            s.pass = pass;
        });
    }
    pub fn resume_call() {
        STATE.with(|s| s.borrow_mut().resumes += 1);
    }
    #[allow(dead_code)] // Gate 2 fixture and pure bookkeeping only.
    pub fn empty() -> bool {
        STATE.with(|s| {
            let s = s.borrow();
            !s.scoped
                && !s.running
                && s.armed.is_none()
                && s.captured.is_none()
                && s.pending.is_none()
                && s.role.is_none()
                && s.process == 0
                && s.job == 0
                && s.calls == 0
                && s.consumed == 0
                && s.resumes == 0
                && s.out.is_none()
                && s.err.is_none()
                && s.pass.is_none()
        })
    }
    pub fn create_call() {
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.calls = s.calls.saturating_add(1);
        });
    }
    #[allow(dead_code)] // Available to future native assertions, no native proof earned here.
    pub fn create_calls() -> u32 {
        STATE.with(|s| s.borrow().calls)
    }
    pub fn capture(reader: impl FnOnce() -> u32, valid: bool, wait: Option<u32>) {
        let error = reader(); // First, before TLS, snapshots or cleanup.
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            if s.running && s.captured.is_none() {
                s.captured = Some(Record {
                    stage: s.pending,
                    error: Some(error),
                    valid,
                    wait,
                    ms: None,
                    out: s.out,
                    err: s.err,
                    pass: s.pass,
                    ..Record::default()
                });
            }
        });
    }
    pub fn failure(
        reader: impl FnOnce() -> u32,
        valid: bool,
        wait: Option<u32>,
        observe: impl FnOnce(),
    ) {
        capture(reader, valid, wait);
        observe();
    }
    pub fn enrich(f: impl FnOnce(&mut Record)) {
        if let Some(mut r) = record() {
            f(&mut r);
            STATE.with(|s| s.borrow_mut().captured = Some(r));
        }
    }
    pub fn record() -> Option<Record> {
        STATE.with(|s| s.borrow().captured)
    }
    fn n<T: std::fmt::Display>(v: Option<T>) -> String {
        v.map_or_else(|| "-".into(), |v| v.to_string())
    }
    pub fn line(context: Context, index: u32, reason: Reason, record: Option<Record>) -> String {
        let r = if reason == Reason::ExecutionFailed {
            record.unwrap_or_default()
        } else {
            Record::default()
        };
        format!(
            "c={} r={} s={} i={} e={} v={} w={} ms={} o={} d={} p={} h={} cw={} cc={} ja={} jt={} jk={} jv={}",
            context.label(),
            reason.as_str(),
            r.stage.map_or("-", Stage::label),
            index,
            n(r.error),
            u8::from(r.valid),
            n(r.wait),
            n(r.ms),
            n(r.out),
            n(r.err),
            n(r.pass),
            n(r.handles),
            n(r.child_wait),
            n(r.child_code),
            n(r.active),
            n(r.total),
            n(r.terminated),
            n(r.violation)
        )
    }

    #[cfg(test)]
    mod pure {
        use super::*;
        // Independent accepted baseline inventory, not generated from Stage::ALL.
        const MANIFEST: &[(u32, &[&str])] = &[
            (64, &["daemon_token_info", "child_token_info"]),
            (89, &["daemon_token_open", "child_token_open"]),
            (221, &["job_create"]),
            (231, &["job_limits"]),
            (240, &["job_ui"]),
            (286, &["pipe_out_create", "pipe_err_create"]),
            (289, &["pipe_out_noinherit", "pipe_err_noinherit"]),
            (
                324,
                &[
                    "loop_out_peek",
                    "loop_err_peek",
                    "final_out_peek",
                    "final_err_peek",
                ],
            ),
            (
                329,
                &[
                    "loop_out_read",
                    "loop_err_read",
                    "final_out_read",
                    "final_err_read",
                ],
            ),
            (414, &["nul_open"]),
            (420, &["attr_size"]),
            (423, &["attr_init"]),
            (430, &["attr_update"]),
            (448, &["create_process"]),
            (471, &["assign_job"]),
            (478, &["resume"]),
            (508, &["wait"]),
            (512, &["exit_code"]),
        ];
        fn mapping_valid(labels: &[&str]) -> bool {
            let mut expected: Vec<_> = MANIFEST
                .iter()
                .flat_map(|(_, v)| v.iter().copied())
                .collect();
            let mut actual = labels.to_vec();
            expected.sort_unstable();
            actual.sort_unstable();
            actual == expected
        }
        #[test]
        fn independent_mapping_and_module_mutants() {
            assert_eq!(MANIFEST.len(), 18);
            let labels: Vec<_> = Stage::ALL.iter().map(|s| s.label()).collect();
            assert!(mapping_valid(&labels));
            for i in 0..labels.len() {
                let mut deleted = labels.clone();
                deleted.remove(i);
                assert!(!mapping_valid(&deleted));
                let mut mislabeled = labels.clone();
                mislabeled[i] = "wrong";
                assert!(!mapping_valid(&mislabeled));
            }
            assert_eq!(
                resolve(Role::Daemon, Op::TokenOpen).label(),
                "daemon_token_open"
            );
            assert_eq!(
                resolve(Role::Daemon, Op::TokenInfo).label(),
                "daemon_token_info"
            );
            assert_eq!(
                resolve(Role::Child, Op::TokenOpen).label(),
                "child_token_open"
            );
            assert_eq!(
                resolve(Role::Child, Op::TokenInfo).label(),
                "child_token_info"
            );
            assert_eq!(
                resolve(Role::Out, Op::PipeCreate).label(),
                "pipe_out_create"
            );
            assert_eq!(
                resolve(Role::Err, Op::PipeCreate).label(),
                "pipe_err_create"
            );
            assert_eq!(
                resolve(Role::Out, Op::PipeNoinherit).label(),
                "pipe_out_noinherit"
            );
            assert_eq!(
                resolve(Role::Err, Op::PipeNoinherit).label(),
                "pipe_err_noinherit"
            );
            assert_eq!(resolve(Role::LoopOut, Op::Peek).label(), "loop_out_peek");
            assert_eq!(resolve(Role::LoopOut, Op::Read).label(), "loop_out_read");
            assert_eq!(resolve(Role::LoopErr, Op::Peek).label(), "loop_err_peek");
            assert_eq!(resolve(Role::LoopErr, Op::Read).label(), "loop_err_read");
            assert_eq!(resolve(Role::FinalOut, Op::Peek).label(), "final_out_peek");
            assert_eq!(resolve(Role::FinalOut, Op::Read).label(), "final_out_read");
            assert_eq!(resolve(Role::FinalErr, Op::Peek).label(), "final_err_peek");
            assert_eq!(resolve(Role::FinalErr, Op::Read).label(), "final_err_read");
        }
        #[test]
        fn scoped_observation_survives_invocation_but_clears_tls() {
            let (value, observation) = observe(|| {
                let _run = Invocation::enter();
                create_call();
                create_call();
                stage(Stage::CreateProcess);
                capture(|| 55, true, None);
                7
            });
            assert_eq!(value, 7);
            assert_eq!(observation.create_calls, 2);
            assert_eq!(observation.record.unwrap().error, Some(55));
            assert_eq!(
                observation.record.unwrap().stage,
                Some(Stage::CreateProcess)
            );
            assert_eq!(create_calls(), 0);
            assert!(record().is_none());
            let ((), next) = observe(|| {
                let _run = Invocation::enter();
            });
            assert_eq!(next.create_calls, 0);
            assert!(next.record.is_none());
            assert!(
                std::panic::catch_unwind(|| observe(|| {
                    let _run = Invocation::enter();
                    create_call();
                    panic!("synthetic observation unwind");
                }))
                .is_err()
            );
            assert_eq!(create_calls(), 0);
            assert!(record().is_none());
        }
        #[test]
        fn injected_metadata_all_stages_and_broken_pipe() {
            let cases = [
                (Stage::DaemonTokenOpen, true, None, false),
                (Stage::DaemonTokenInfo, true, None, false),
                (Stage::ChildTokenOpen, true, None, false),
                (Stage::ChildTokenInfo, true, None, false),
                (Stage::PipeOutCreate, true, None, false),
                (Stage::PipeErrCreate, true, None, false),
                (Stage::PipeOutNoinherit, true, None, false),
                (Stage::PipeErrNoinherit, true, None, false),
                (Stage::JobCreate, true, None, false),
                (Stage::JobLimits, true, None, false),
                (Stage::JobUi, true, None, false),
                (Stage::NulOpen, true, None, false),
                (Stage::AttrSize, false, None, false),
                (Stage::AttrInit, true, None, false),
                (Stage::AttrUpdate, true, None, false),
                (Stage::CreateProcess, true, None, false),
                (Stage::AssignJob, true, None, false),
                (Stage::Resume, true, None, false),
                (Stage::LoopOutPeek, true, None, true),
                (Stage::LoopErrPeek, true, None, true),
                (Stage::LoopOutRead, true, None, true),
                (Stage::LoopErrRead, true, None, true),
                (Stage::FinalOutPeek, true, None, true),
                (Stage::FinalErrPeek, true, None, true),
                (Stage::FinalOutRead, true, None, true),
                (Stage::FinalErrRead, true, None, true),
                (Stage::Wait, true, Some(0xffff_ffff), false),
                (Stage::ExitCode, true, None, false),
            ];
            assert_eq!(cases.len(), 28);
            assert_eq!(cases.map(|c| c.0), Stage::ALL);
            for (selected, valid, wait, broken_pipe_success) in cases {
                for error in [55, 109] {
                    let (failed, observation) = observe(|| {
                        arm(selected, error);
                        let _run = Invocation::enter();
                        let injected = stage(selected).unwrap();
                        assert_eq!(stage(selected), None); // consumed once
                        capture_injected(selected, injected)
                    });
                    assert_eq!(failed, !(error == 109 && broken_pipe_success));
                    if failed {
                        let r = observation.record.unwrap();
                        assert_eq!(
                            (r.stage, r.error, r.valid, r.wait),
                            (Some(selected), Some(error), valid, wait),
                            "{selected:?}"
                        );
                    } else {
                        assert!(observation.record.is_none());
                    }
                    assert_eq!(observation.create_calls, 0); // bookkeeping only
                    assert!(record().is_none());
                }
            }
        }
        #[test]
        fn lifecycle_one_shot_unwind_and_counter() {
            {
                let _scope = Scope::enter();
                arm(Stage::Resume, 55);
                {
                    let _run = Invocation::enter();
                    assert!(record().is_none());
                    assert_eq!(stage(Stage::Wait), None);
                    assert_eq!(stage(Stage::Resume), Some(55));
                    assert_eq!(stage(Stage::Resume), None);
                    create_call();
                    assert_eq!(create_calls(), 1);
                    assert!(std::panic::catch_unwind(Invocation::enter).is_err());
                    capture(|| 55, true, None);
                    assert_eq!(record().unwrap().error, Some(55));
                }
                assert_eq!(record().unwrap().error, Some(55));
                {
                    let _run = Invocation::enter();
                    assert!(record().is_none());
                }
            }
            assert!(record().is_none());
            assert!(
                std::panic::catch_unwind(|| {
                    let _scope = Scope::enter();
                    let _run = Invocation::enter();
                    capture(|| 7, true, None);
                    panic!("synthetic unwind");
                })
                .is_err()
            );
            assert!(record().is_none());
            assert!(!STATE.with(|s| s.borrow().running));
        }
        #[test]
        fn error_reader_precedes_mock_cleanup_and_preserves_first() {
            let _scope = Scope::enter();
            let _run = Invocation::enter();
            stage(Stage::Wait);
            let mock = std::cell::Cell::new(123u32);
            failure(|| mock.get(), true, Some(u32::MAX), || mock.set(999)); // Pure mock cleanup/error clobber, no Win32 call.
            capture(|| mock.get(), true, None);
            assert_eq!(record().unwrap().error, Some(123));
            assert_eq!(record().unwrap().wait, Some(u32::MAX));
            assert_eq!(mock.get(), 999);
        }
        #[test]
        fn complete_format_bounds_indices_validity_and_privacy() {
            let max = Record {
                stage: Some(Stage::PipeErrNoinherit),
                error: Some(u32::MAX),
                valid: true,
                wait: Some(u32::MAX),
                ms: Some(u64::MAX),
                out: Some(u64::MAX),
                err: Some(u64::MAX),
                pass: Some(u32::MAX),
                handles: Some(u32::MAX),
                child_wait: Some(u32::MAX),
                child_code: Some(u32::MAX),
                active: Some(u32::MAX),
                total: Some(u32::MAX),
                terminated: Some(u32::MAX),
                violation: Some(u32::MAX),
            };
            for stage in Stage::ALL {
                for context in [
                    Context::SlotReuse,
                    Context::Unduplicable,
                    Context::Tree,
                    Context::Overflow,
                    Context::Handles,
                    Context::Cancel,
                    Context::Shutdown,
                    Context::Fresh,
                    Context::Fail,
                    Context::Echo,
                    Context::Cwd,
                    Context::Direct,
                    Context::Leak,
                ] {
                    let line = line(
                        context,
                        u32::MAX,
                        Reason::ExecutionFailed,
                        Some(Record {
                            stage: Some(stage),
                            ..max
                        }),
                    );
                    assert!(line.len() <= 384, "{} {}", line.len(), line);
                    assert!(line.contains("i=4294967295 e=4294967295 v=1"));
                }
            }
            for index in [3, 7] {
                assert_eq!(
                    line(Context::Leak, index, Reason::ExecutionFailed, None),
                    format!(
                        "c=leak r=execution_failed s=- i={index} e=- v=0 w=- ms=- o=- d=- p=- h=- cw=- cc=- ja=- jt=- jk=- jv=-"
                    )
                );
            }
            for reason in [
                Reason::InvalidArguments,
                Reason::IdentityMismatch,
                Reason::CleanupUnconfirmed,
            ] {
                let text = line(Context::Leak, 7, reason, Some(max));
                assert!(text.contains(&format!("r={} s=- i=7 e=- v=0", reason.as_str())));
            }
            let text = line(
                Context::Unduplicable,
                7,
                Reason::ExecutionFailed,
                Some(Record {
                    valid: false,
                    ..max
                }),
            );
            assert!(text.contains("v=0"));
            // Synthetic private payloads cannot be supplied to this typed interface.
            for payload in [
                r"C:\private\sentinel",
                "--secret-argv",
                "S-1-5-21-SECRET",
                "ENV_SECRET=abc",
                "raw-output-secret",
                "0xdeadbeef",
                "Local\\private-event",
            ] {
                assert!(!text.contains(payload));
            }
        }
    }
}
