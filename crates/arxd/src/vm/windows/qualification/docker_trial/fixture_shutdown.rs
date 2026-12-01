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

    pub fn consume(&mut self, ticket: Ticket, peer: PeerId) -> Result<(), NativeRefusal> {
        if self.ticket != ticket || self.peer != peer {
            return Err(REFUSED);
        }
        self.advance(Milestone::ShutdownReady, Milestone::ShutdownStarted)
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

#[cfg(test)]
mod tests;
