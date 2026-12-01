//! Custody and ordering for the one shutdown-only resume.
use super::{NativeRefusal, PeerId, Phase, Ticket};

const REFUSED: NativeRefusal = NativeRefusal::NetworkFenceUnverified;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Milestone {
    AwaitRefusals,
    AwaitRestore,
    AwaitReport,
    ShutdownReady,
    ShutdownStarted,
}

pub(super) struct ShutdownResume {
    ticket: Ticket,
    peer: PeerId,
    milestone: Milestone,
    trial_cutoff: Option<u64>,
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
            trial_cutoff: None,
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

    /// Consumes the resume for this run's trial, whose cutoff then binds the
    /// drain's `cont` and powerdown.
    pub fn consume(
        &mut self,
        ticket: Ticket,
        peer: PeerId,
        trial_cutoff: u64,
    ) -> Result<(), NativeRefusal> {
        if self.ticket != ticket || self.peer != peer {
            return Err(REFUSED);
        }
        self.advance(Milestone::ShutdownReady, Milestone::ShutdownStarted)?;
        self.trial_cutoff = Some(trial_cutoff);
        Ok(())
    }

    pub fn trial_cutoff(&self) -> Option<u64> {
        self.trial_cutoff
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
/// `trial_open` reports whether the consumed resume's trial cutoff is still
/// ahead; after it, the fixture is never resumed.
pub(super) fn drain_path(
    installer: bool,
    continued: bool,
    fixture: Option<&ShutdownResume>,
    trial_open: impl FnOnce(u64) -> bool,
) -> DrainPath {
    match (installer, continued, fixture) {
        (true, _, _) => DrainPath::Installer,
        (false, true, None) => DrainPath::Powerdown,
        (false, true, Some(guard))
            if guard.authorized() && guard.trial_cutoff().is_some_and(trial_open) =>
        {
            DrainPath::FixtureResume
        }
        _ => DrainPath::Uncertain,
    }
}

#[cfg(test)]
mod tests;
