use super::{
    ATTR_DISABLED, ATTR_ENABLE_ON_EXEC, ATTR_EXCLUDE_HV, ATTR_EXCLUDE_KERNEL, ATTR_INHERIT,
    ATTR_INHERIT_THREAD, ATTR_REMOVE_ON_EXEC, ATTR_SIGTRAP, ExecMonitorError, GenerationMonitor,
    ImmediateCheckFailure, InvalidationReason, MonitorBackend, MonitorState, PERF_FLAG_FD_CLOEXEC,
    PerfEventAttr, check_invalidated_immediately, classify_open_errno, classify_revents,
};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    mem::{align_of, offset_of, size_of},
};

/// A deterministic backend whose next observation the test sets.
struct Fake {
    state: Cell<MonitorState>,
    polls: Cell<usize>,
}

impl Fake {
    fn live() -> Self {
        Self {
            state: Cell::new(MonitorState::Live),
            polls: Cell::new(0),
        }
    }
}

impl MonitorBackend for Fake {
    fn poll_state(&self) -> MonitorState {
        self.polls.set(self.polls.get() + 1);
        self.state.get()
    }
}

impl MonitorBackend for &Fake {
    fn poll_state(&self) -> MonitorState {
        (*self).poll_state()
    }
}

const ALL_REASONS: [InvalidationReason; 7] = [
    InvalidationReason::Hangup,
    InvalidationReason::Error,
    InvalidationReason::InvalidFd,
    InvalidationReason::UnexpectedEvents(0x0004),
    InvalidationReason::PollFailed(4),
    InvalidationReason::LostCustody,
    InvalidationReason::ArmingRefused,
];

#[test]
fn attr_layout_matches_perf_attr_size_ver5() {
    assert_eq!(size_of::<PerfEventAttr>(), 112);
    assert_eq!(align_of::<PerfEventAttr>(), 8);
    let offsets = [
        (offset_of!(PerfEventAttr, type_), 0),
        (offset_of!(PerfEventAttr, size), 4),
        (offset_of!(PerfEventAttr, config), 8),
        (offset_of!(PerfEventAttr, sample_period), 16),
        (offset_of!(PerfEventAttr, sample_type), 24),
        (offset_of!(PerfEventAttr, read_format), 32),
        (offset_of!(PerfEventAttr, flags), 40),
        (offset_of!(PerfEventAttr, wakeup_events), 48),
        (offset_of!(PerfEventAttr, bp_type), 52),
        (offset_of!(PerfEventAttr, config1), 56),
        (offset_of!(PerfEventAttr, config2), 64),
        (offset_of!(PerfEventAttr, branch_sample_type), 72),
        (offset_of!(PerfEventAttr, sample_regs_user), 80),
        (offset_of!(PerfEventAttr, sample_stack_user), 88),
        (offset_of!(PerfEventAttr, clockid), 92),
        (offset_of!(PerfEventAttr, sample_regs_intr), 96),
        (offset_of!(PerfEventAttr, aux_watermark), 104),
        (offset_of!(PerfEventAttr, sample_max_stack), 108),
        (offset_of!(PerfEventAttr, reserved_2), 110),
    ];
    for (actual, expected) in offsets {
        assert_eq!(actual, expected);
    }
}

#[test]
fn bitfield_positions_match_the_uapi_header() {
    // disabled:1 inherit:1 pinned:1 exclusive:1 exclude_user:1
    // exclude_kernel:1 exclude_hv:1 ... bpf_event (bit 30) ...
    // inherit_thread (35) remove_on_exec (36) sigtrap (37).
    assert_eq!(ATTR_DISABLED, 1 << 0);
    assert_eq!(ATTR_INHERIT, 1 << 1);
    assert_eq!(ATTR_EXCLUDE_KERNEL, 1 << 5);
    assert_eq!(ATTR_EXCLUDE_HV, 1 << 6);
    assert_eq!(ATTR_ENABLE_ON_EXEC, 1 << 12);
    assert_eq!(ATTR_INHERIT_THREAD, 1 << 35);
    assert_eq!(ATTR_REMOVE_ON_EXEC, 1 << 36);
    assert_eq!(ATTR_SIGTRAP, 1 << 37);
    assert_eq!(PERF_FLAG_FD_CLOEXEC, 8);
}

#[test]
fn monitor_attr_is_an_enabled_non_inheriting_user_dummy_removed_on_exec() {
    let attr = PerfEventAttr::remove_on_exec_dummy();
    assert_eq!(attr.type_, 1, "PERF_TYPE_SOFTWARE");
    assert_eq!(attr.config, 9, "PERF_COUNT_SW_DUMMY");
    assert_eq!(attr.size, 112, "PERF_ATTR_SIZE_VER5");
    assert_eq!(attr.flags & ATTR_DISABLED, 0, "enabled at creation");
    assert_eq!(attr.flags & ATTR_INHERIT, 0, "never inherited");
    assert_eq!(attr.flags & ATTR_INHERIT_THREAD, 0);
    assert_eq!(attr.flags & ATTR_ENABLE_ON_EXEC, 0);
    assert_eq!(attr.flags & ATTR_SIGTRAP, 0);
    assert_ne!(attr.flags & ATTR_EXCLUDE_KERNEL, 0);
    assert_ne!(attr.flags & ATTR_EXCLUDE_HV, 0);
    assert_ne!(attr.flags & ATTR_REMOVE_ON_EXEC, 0);
    // bpf_event, not remove_on_exec, is bit 30.
    assert_eq!(attr.flags & (1 << 30), 0);
    assert_eq!(attr.flags, 0x0000_0010_0000_0060);
}

#[test]
fn monitor_attr_wire_image_is_pinned() {
    let bytes = PerfEventAttr::remove_on_exec_dummy().to_le_bytes();
    let mut expected = [0_u8; 112];
    expected[0] = 1; // type
    expected[4] = 112; // size
    expected[8] = 9; // config
    expected[40] = 0x60; // exclude_kernel | exclude_hv
    expected[44] = 0x10; // remove_on_exec, bit 36
    assert_eq!(bytes, expected);
}

#[test]
fn wire_image_places_every_field_at_its_offset() {
    let attr = PerfEventAttr {
        type_: 0x0101_0101,
        size: 0x0202_0202,
        config: 0x0303_0303_0303_0303,
        sample_period: 0x0404_0404_0404_0404,
        sample_type: 0x0505_0505_0505_0505,
        read_format: 0x0606_0606_0606_0606,
        flags: 0x0707_0707_0707_0707,
        wakeup_events: 0x0808_0808,
        bp_type: 0x0909_0909,
        config1: 0x0a0a_0a0a_0a0a_0a0a,
        config2: 0x0b0b_0b0b_0b0b_0b0b,
        branch_sample_type: 0x0c0c_0c0c_0c0c_0c0c,
        sample_regs_user: 0x0d0d_0d0d_0d0d_0d0d,
        sample_stack_user: 0x0e0e_0e0e,
        clockid: 0x0f0f_0f0f,
        sample_regs_intr: 0x1010_1010_1010_1010,
        aux_watermark: 0x1111_1111,
        sample_max_stack: 0x1212,
        reserved_2: 0x1313,
    };
    let bytes = attr.to_le_bytes();
    let spans: [(usize, usize, u8); 19] = [
        (0, 4, 1),
        (4, 8, 2),
        (8, 16, 3),
        (16, 24, 4),
        (24, 32, 5),
        (32, 40, 6),
        (40, 48, 7),
        (48, 52, 8),
        (52, 56, 9),
        (56, 64, 10),
        (64, 72, 11),
        (72, 80, 12),
        (80, 88, 13),
        (88, 92, 14),
        (92, 96, 15),
        (96, 104, 16),
        (104, 108, 17),
        (108, 110, 18),
        (110, 112, 19),
    ];
    for (start, end, value) in spans {
        assert!(
            bytes[start..end].iter().all(|byte| *byte == value),
            "{start}..{end}"
        );
    }
}

#[test]
fn open_errnos_never_succeed_and_classify_exactly() {
    assert_eq!(classify_open_errno(1), ExecMonitorError::Denied(1));
    assert_eq!(classify_open_errno(13), ExecMonitorError::Denied(13));
    assert_eq!(classify_open_errno(38), ExecMonitorError::Unsupported(38));
    assert_eq!(classify_open_errno(95), ExecMonitorError::Unsupported(95));
    assert_eq!(classify_open_errno(22), ExecMonitorError::Unsupported(22));
    for errno in [0, 2, 4, 9, 12, 16, 19, 24] {
        assert_eq!(classify_open_errno(errno), ExecMonitorError::Os(errno));
    }
}

#[test]
fn only_empty_or_lone_pollin_is_live() {
    assert_eq!(classify_revents(0), MonitorState::Live);
    assert_eq!(classify_revents(0x0001), MonitorState::Live);
    let invalid = |reason| MonitorState::Invalidated(reason);
    assert_eq!(
        classify_revents(0x0010),
        invalid(InvalidationReason::Hangup)
    );
    assert_eq!(
        classify_revents(0x0011),
        invalid(InvalidationReason::Hangup)
    );
    assert_eq!(classify_revents(0x0008), invalid(InvalidationReason::Error));
    assert_eq!(classify_revents(0x0018), invalid(InvalidationReason::Error));
    assert_eq!(
        classify_revents(0x0020),
        invalid(InvalidationReason::InvalidFd)
    );
    assert_eq!(
        classify_revents(0x0038),
        invalid(InvalidationReason::InvalidFd)
    );
    for bits in [0x0002, 0x0004, 0x0040, 0x0100, 0x2000, 0x0005] {
        assert_eq!(
            classify_revents(bits),
            invalid(InvalidationReason::UnexpectedEvents(bits))
        );
    }
}

#[test]
fn live_backend_keeps_generation_open_and_polls_before_each_use() {
    let fake = Fake::live();
    let generation = GenerationMonitor::new(&fake);
    for use_number in 1..=3 {
        assert_eq!(generation.verify_before_use(), Ok(()));
        assert_eq!(fake.polls.get(), use_number, "one poll per use");
    }
    assert!(!generation.is_invalidated());
}

#[test]
fn every_backend_invalidation_is_permanent() {
    let observed = ALL_REASONS
        .into_iter()
        .filter(|reason| *reason != InvalidationReason::LostCustody);
    for reason in observed {
        let fake = Fake::live();
        let generation = GenerationMonitor::new(&fake);
        assert_eq!(generation.verify_before_use(), Ok(()));
        fake.state.set(MonitorState::Invalidated(reason));
        assert_eq!(generation.verify_before_use(), Err(reason));
        // The backend recovering never reopens the generation.
        fake.state.set(MonitorState::Live);
        let polls = fake.polls.get();
        for _ in 0..3 {
            assert_eq!(generation.verify_before_use(), Err(reason));
        }
        assert!(generation.is_invalidated());
        assert_eq!(fake.polls.get(), polls, "no poll after invalidation");
    }
}

#[test]
fn hangup_then_error_keeps_the_first_reason() {
    let fake = Fake::live();
    let generation = GenerationMonitor::new(&fake);
    fake.state
        .set(MonitorState::Invalidated(InvalidationReason::Hangup));
    assert_eq!(
        generation.verify_before_use(),
        Err(InvalidationReason::Hangup)
    );
    fake.state
        .set(MonitorState::Invalidated(InvalidationReason::Error));
    generation.invalidate_custody();
    assert_eq!(
        generation.verify_before_use(),
        Err(InvalidationReason::Hangup)
    );
}

#[test]
fn lost_custody_invalidates_a_live_generation_permanently() {
    let fake = Fake::live();
    let generation = GenerationMonitor::new(&fake);
    assert_eq!(generation.verify_before_use(), Ok(()));
    generation.invalidate_custody();
    assert!(generation.is_invalidated());
    for _ in 0..3 {
        assert_eq!(
            generation.verify_before_use(),
            Err(InvalidationReason::LostCustody)
        );
    }
    assert_eq!(fake.polls.get(), 1, "custody loss needs no observation");
}

/// A backend whose own generation loses custody while it is observed.
struct LosesCustodyDuringPoll<'a>(
    &'a Cell<Option<&'a GenerationMonitor<LosesCustodyDuringPoll<'a>>>>,
);

impl MonitorBackend for LosesCustodyDuringPoll<'_> {
    fn poll_state(&self) -> MonitorState {
        if let Some(generation) = self.0.get() {
            generation.invalidate_custody();
        }
        MonitorState::Live
    }
}

#[test]
fn custody_lost_during_an_observation_wins_over_its_live_result() {
    let slot = Cell::new(None);
    let generation = GenerationMonitor::new(LosesCustodyDuringPoll(&slot));
    assert_eq!(generation.verify_before_use(), Ok(()));
    slot.set(Some(&generation));
    assert_eq!(
        generation.verify_before_use(),
        Err(InvalidationReason::LostCustody)
    );
    slot.set(None);
    assert_eq!(
        generation.verify_before_use(),
        Err(InvalidationReason::LostCustody)
    );
}

#[test]
fn refused_arming_closes_the_generation_from_the_start() {
    let denials = [
        ExecMonitorError::Denied(13),
        ExecMonitorError::Denied(1),
        ExecMonitorError::Unsupported(22),
        ExecMonitorError::Os(24),
        ExecMonitorError::Map(12),
        ExecMonitorError::NotPerfEvent,
        ExecMonitorError::NotLive(InvalidationReason::Hangup),
    ];
    for denial in denials {
        let generation = GenerationMonitor::<Fake>::from_arming(Err(denial));
        assert!(generation.is_invalidated());
        for _ in 0..3 {
            assert_eq!(
                generation.verify_before_use(),
                Err(InvalidationReason::ArmingRefused)
            );
        }
    }
}

#[test]
fn successful_arming_opens_a_generation_that_still_checks_its_backend() {
    let fake = Fake::live();
    let generation = GenerationMonitor::from_arming(Ok::<_, ExecMonitorError>(&fake));
    assert!(!generation.is_invalidated());
    assert_eq!(generation.verify_before_use(), Ok(()));
    fake.state
        .set(MonitorState::Invalidated(InvalidationReason::Hangup));
    assert_eq!(
        generation.verify_before_use(),
        Err(InvalidationReason::Hangup)
    );
}

#[test]
fn errors_and_reasons_render_distinctly() {
    let mut rendered: Vec<String> = ALL_REASONS.iter().map(ToString::to_string).collect();
    rendered.extend(
        [
            ExecMonitorError::Denied(13),
            ExecMonitorError::Unsupported(22),
            ExecMonitorError::Os(24),
            ExecMonitorError::Map(12),
            ExecMonitorError::NotPerfEvent,
            ExecMonitorError::NotLive(InvalidationReason::Hangup),
        ]
        .iter()
        .map(ToString::to_string),
    );
    let count = rendered.len();
    rendered.sort();
    rendered.dedup();
    assert_eq!(rendered.len(), count);
}

/// A backend that replays a fixed script of observations, then stays on the
/// last one.
struct Scripted {
    script: RefCell<VecDeque<MonitorState>>,
    last: Cell<MonitorState>,
}

impl Scripted {
    fn new(script: &[MonitorState]) -> Self {
        Self {
            script: RefCell::new(script.iter().copied().collect()),
            last: Cell::new(MonitorState::Live),
        }
    }
}

impl MonitorBackend for Scripted {
    fn poll_state(&self) -> MonitorState {
        if let Some(next) = self.script.borrow_mut().pop_front() {
            self.last.set(next);
        }
        self.last.get()
    }
}

const HUNG_UP: MonitorState = MonitorState::Invalidated(InvalidationReason::Hangup);

#[test]
fn immediate_check_rejects_a_hangup_that_arrives_one_poll_late() {
    // A delayed-invalidation backend: still live on the first check after
    // the event, hung up from the second check on.
    let generation = GenerationMonitor::new(Scripted::new(&[MonitorState::Live, HUNG_UP]));
    assert_eq!(
        check_invalidated_immediately(&generation, InvalidationReason::Hangup),
        Err(ImmediateCheckFailure::FirstCheck(Ok(())))
    );
    // The late hangup is still latched afterwards; it was never tolerated.
    assert_eq!(
        generation.verify_before_use(),
        Err(InvalidationReason::Hangup)
    );
}

#[test]
fn immediate_check_accepts_a_hangup_on_the_first_check() {
    let generation = GenerationMonitor::new(Scripted::new(&[HUNG_UP, MonitorState::Live]));
    assert_eq!(
        check_invalidated_immediately(&generation, InvalidationReason::Hangup),
        Ok(())
    );
    assert!(generation.is_invalidated());
}

#[test]
fn immediate_check_rejects_another_first_reason() {
    let generation = GenerationMonitor::new(Scripted::new(&[MonitorState::Invalidated(
        InvalidationReason::Error,
    )]));
    assert_eq!(
        check_invalidated_immediately(&generation, InvalidationReason::Hangup),
        Err(ImmediateCheckFailure::FirstCheck(Err(
            InvalidationReason::Error
        )))
    );
}

#[test]
fn immediate_check_rejects_a_generation_invalidated_before_the_event() {
    let generation = GenerationMonitor::new(Scripted::new(&[HUNG_UP]));
    assert_eq!(
        generation.verify_before_use(),
        Err(InvalidationReason::Hangup)
    );
    assert_eq!(
        check_invalidated_immediately(&generation, InvalidationReason::Hangup),
        Err(ImmediateCheckFailure::AlreadyInvalidated(
            InvalidationReason::Hangup
        ))
    );
}
