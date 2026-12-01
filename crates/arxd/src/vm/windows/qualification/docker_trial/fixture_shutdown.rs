//! Custody and ordering for the one shutdown-only resume.
use super::{NativeRefusal, PeerId, Phase, Ticket};
use tokio::time::Instant as Deadline;

const REFUSED: NativeRefusal = NativeRefusal::NetworkFenceUnverified;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Milestone {
    AwaitRefusals,
    AwaitRestore,
    AwaitReport,
    ShutdownReady,
    ShutdownStarted,
}

/// The trial cutoff, captured once when the resume is consumed and never
/// re-derived. `deadline` is the monotonic instant that bounds the QMP
/// resume; `uptime_ms` is the same cutoff on the boot uptime clock that the
/// collector's release rule uses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TrialCutoff {
    deadline: Deadline,
    uptime_ms: u64,
}

impl TrialCutoff {
    pub fn capture(deadline: Deadline, uptime_ms: u64) -> Self {
        Self {
            deadline,
            uptime_ms,
        }
    }

    pub fn deadline(self) -> Deadline {
        self.deadline
    }

    /// Open only while both clocks are before the captured cutoff.
    pub fn open(self, now: Deadline, uptime_ms: u64) -> bool {
        now < self.deadline && uptime_ms < self.uptime_ms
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
    ) -> Result<(), NativeRefusal> {
        if self.ticket != ticket || self.peer != peer {
            return Err(REFUSED);
        }
        self.advance(Milestone::ShutdownReady, Milestone::ShutdownStarted)?;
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

#[cfg(test)]
mod tests;
