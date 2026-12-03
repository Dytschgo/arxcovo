//! Custody and ordering for the one shutdown-only resume.
use super::{NativeRefusal, PeerId, Phase, Ticket};
pub(super) use crate::vm::qmp::guarded_stdin::TrialCutoff;
use std::time::Duration;
use tokio::time::Instant as Deadline;

const REFUSED: NativeRefusal = NativeRefusal::NetworkFenceUnverified;
const QMP_RELEASE_RESERVE: Duration = Duration::from_secs(3);
const REAP_RELEASE_RESERVE: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Milestone {
    AwaitRefusals,
    AwaitRestore,
    AwaitReport,
    ShutdownReady,
    ShutdownStarted,
    ShutdownRejected,
}

/// Effective cutoffs for one native fixture drain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct DrainBounds {
    /// Cutoff carried intact to QMP and the guarded stdin worker: restricted
    /// by a shorter release budget, never extended by a longer one.
    pub qmp_dispatch: TrialCutoff,
    /// Monotonic bound for clean reap and custody checks before `trial` closes.
    pub clean_bound: Deadline,
    /// Monotonic bound for reaping the cleanly shut down fixture child.
    pub reap_by: Deadline,
    /// Monotonic bound kept available for bounded failure teardown after expiry.
    pub failure_bound: Deadline,
}

/// Computes fixture drain bounds from the captured `trial` cutoff and the
/// drain's `release` budget. A shorter release budget restricts dispatch
/// further, a fresh 30 s release budget never extends `trial` on either clock,
/// and bounded failure teardown stays available after trial expiry.
pub(super) fn drain_bounds(trial: TrialCutoff, release: TrialCutoff, now: Deadline) -> DrainBounds {
    let qmp_release_deadline = release
        .deadline()
        .checked_sub(QMP_RELEASE_RESERVE)
        .unwrap_or(now);
    let qmp_reserve_ms = u64::try_from(QMP_RELEASE_RESERVE.as_millis()).unwrap_or(u64::MAX);
    let qmp_release = match release.uptime_ms() {
        Some(uptime) => {
            TrialCutoff::capture(qmp_release_deadline, uptime.saturating_sub(qmp_reserve_ms))
        }
        None => TrialCutoff::monotonic(qmp_release_deadline),
    };
    let qmp_dispatch = trial.restrict(qmp_release);
    let clean_bound = trial.restrict(release).deadline();
    let reap_release_deadline = release
        .deadline()
        .checked_sub(REAP_RELEASE_RESERVE)
        .unwrap_or(now);
    let reap_by = clean_bound.min(reap_release_deadline);
    DrainBounds {
        qmp_dispatch,
        clean_bound,
        reap_by,
        failure_bound: release.deadline(),
    }
}

pub(super) struct ShutdownResume {
    ticket: Ticket,
    peer: PeerId,
    milestone: Milestone,
    trial: Option<TrialCutoff>,
}

impl ShutdownResume {
    pub fn new(ticket: Ticket, peer: PeerId, open_minimal: bool) -> Result<Self, NativeRefusal> {
        if ticket.phase != Phase::PublicFixture || !open_minimal {
            return Err(REFUSED);
        }
        Ok(Self {
            ticket,
            peer,
            milestone: Milestone::AwaitRefusals,
            trial: None,
        })
    }

    pub fn allow_probe(&self, ticket: Ticket, peer: PeerId) -> Result<(), NativeRefusal> {
        (self.ticket == ticket && self.peer == peer && self.milestone == Milestone::AwaitRefusals)
            .then_some(())
            .ok_or(REFUSED)
    }

    pub fn recorded_refusals(&mut self) -> Result<(), NativeRefusal> {
        self.advance(Milestone::AwaitRefusals, Milestone::AwaitRestore)
    }

    pub fn restored_route(&mut self) -> Result<(), NativeRefusal> {
        self.advance(Milestone::AwaitRestore, Milestone::AwaitReport)
    }

    pub fn verified_report(&mut self) -> Result<(), NativeRefusal> {
        self.advance(Milestone::AwaitReport, Milestone::ShutdownReady)
    }

    /// Consumes the resume for this run's trial. The captured cutoff then
    /// binds the drain's `cont`, powerdown and release decision.
    pub fn consume(
        &mut self,
        ticket: Ticket,
        peer: PeerId,
        trial: TrialCutoff,
        verify_restored: impl FnOnce() -> Result<(), NativeRefusal>,
    ) -> Result<(), NativeRefusal> {
        if self.ticket != ticket || self.peer != peer || self.milestone != Milestone::ShutdownReady
        {
            return Err(REFUSED);
        }
        self.milestone = Milestone::ShutdownRejected;
        verify_restored()?;
        self.milestone = Milestone::ShutdownStarted;
        self.trial = Some(trial);
        Ok(())
    }

    pub fn trial(&self) -> Option<TrialCutoff> {
        self.trial
    }

    pub fn authorized(&self) -> bool {
        self.milestone == Milestone::ShutdownStarted
    }

    fn advance(&mut self, from: Milestone, to: Milestone) -> Result<(), NativeRefusal> {
        if self.milestone != from {
            return Err(REFUSED);
        }
        self.milestone = to;
        Ok(())
    }
}

/// How the native drain may end a boot's guest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DrainPath {
    /// The installer reports its own completion.
    Installer,
    /// Ordinary guest powerdown for every non-fixture boot.
    Powerdown,
    /// The one checked `cont` and `system_powerdown` for a fixture whose
    /// ordered prerequisites all passed.
    FixtureResume,
    /// No guest shutdown is attempted. The job is terminated and the checked
    /// release records a dirty release, `TeardownUncertain` and a retained
    /// charge.
    Uncertain,
}

/// A fixture boot never takes ordinary powerdown. A responsive guest could
/// otherwise give a clean release after a failure before the backend paused
/// it, and clear the charge without the amendment prerequisites.
/// `trial_open` reports whether the consumed resume's captured cutoff is
/// still ahead; after it, the fixture is never resumed.
pub(super) fn drain_path(
    installer: bool,
    continued: bool,
    fixture: Option<&ShutdownResume>,
    trial_open: impl FnOnce(TrialCutoff) -> bool,
) -> DrainPath {
    match (installer, continued, fixture) {
        (true, _, _) => DrainPath::Installer,
        (false, true, None) => DrainPath::Powerdown,
        (false, true, Some(guard))
            if guard.authorized() && guard.trial().is_some_and(trial_open) =>
        {
            DrainPath::FixtureResume
        }
        _ => DrainPath::Uncertain,
    }
}

/// The final release decision for a fixture boot, taken after QMP shutdown
/// and every custody check. It is clean only for the consumed resume and only
/// while the same captured cutoff is still open on both clocks, matching the
/// collector's rule that a release must finish before the trial cutoff.
pub(super) fn release_within_trial(
    fixture: Option<&ShutdownResume>,
    trial_open: impl FnOnce(TrialCutoff) -> bool,
) -> bool {
    fixture.is_none_or(|guard| guard.authorized() && guard.trial().is_some_and(trial_open))
}

/// Executes the guarded QMP shutdown-only resume (`query-status`, `cont`,
/// `system_powerdown`, guest `SHUTDOWN`) under `bounds.qmp_dispatch`, returning
/// `true` only if QMP succeeded cleanly, the guarded stdin channel is not
/// poisoned, and `trial` remains open on every carried clock.
pub(super) async fn execute_fixture_resume<R, W>(
    qmp: crate::vm::qmp::Qmp<R, W>,
    cancel: &crate::service::Shutdown,
    trial: TrialCutoff,
    bounds: DrainBounds,
    clocks: &dyn crate::vm::qmp::guarded_stdin::ClockSource,
    verify_restored: impl Fn() -> bool + Send + 'static,
) -> bool
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    qmp.resume_for_fixture_shutdown(cancel, bounds.qmp_dispatch, verify_restored)
        .await
        .is_ok()
        && trial.is_open(clocks)
}

#[cfg(test)]
pub(in crate::vm::windows::qualification) mod tests;
