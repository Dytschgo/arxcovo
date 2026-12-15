//! Bounded private service–actor protocol (F-3 §2), separate from ARXQ and MCP.
//!
//! One fixed-layout frame per message: a 146-byte header naming the protocol version, typed
//! verb, request sequence, session challenge, installation, host boot, invocation, transaction,
//! operation, attempt, writer generation, expected journal revision and a `CLOCK_MONOTONIC`
//! deadline, then at most `MAX_BODY` body bytes. Each side owns one `Session` per connection
//! (one reader per protocol): it accepts only the exact binding it authenticated, strictly the
//! next sequence, verbs of the opposite role, a live deadline and a bounded number of
//! outstanding requests. It also tracks its own outstanding request sequences: a reply is
//! accepted only for the oldest request it sent, with that request's exact scope, so an
//! unsolicited, duplicated or mis-scoped peer reply refuses. Stale, reordered, replayed,
//! role-confused, oversized or foreign frames refuse. No DB handle, proof constructor, private key, raw public input or
//! executable name is representable: bodies are opaque bounded bytes interpreted per verb by
//! the receiving role, and a stream framing carries one 4-byte big-endian length.
#![forbid(unsafe_code)]

use anyhow::{Result, bail, ensure};
use std::{
    collections::VecDeque,
    io::{Read, Write},
};

pub(crate) const MAGIC: &[u8; 4] = b"ARXA";
pub(crate) const VERSION: u8 = 1;
pub(crate) const HEADER: usize = 146;
pub(crate) const MAX_BODY: usize = 4096;
pub(crate) const MAX_FRAME: usize = HEADER + MAX_BODY;
/// Outstanding requests one side may have unanswered.
pub(crate) const MAX_PENDING: usize = 8;

/// Which side sent a verb. A session only accepts verbs of its peer's role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Role {
    Service,
    Actor,
}

macro_rules! verbs {
    ($($name:ident = $value:literal => $role:ident),* $(,)?) => {
        /// Typed role messages; nothing outside this list decodes.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub(crate) enum Verb { $($name = $value),* }
        impl Verb {
            pub(crate) fn from_byte(b: u8) -> Option<Self> {
                match b { $($value => Some(Self::$name),)* _ => None }
            }
            pub(crate) const fn sender(self) -> Role {
                match self { $(Self::$name => Role::$role),* }
            }
        }
    };
}

verbs! {
    Hello = 1 => Actor,
    Challenge = 2 => Service,
    HelloProof = 3 => Actor,
    Enrolled = 4 => Service,
    Reserve = 5 => Service,
    Commit = 6 => Service,
    QualifierStep = 7 => Service,
    Prepare = 8 => Service,
    Cleanup = 9 => Service,
    GuestStart = 10 => Service,
    GuestStop = 11 => Service,
    GuestForce = 12 => Service,
    GuestRecover = 13 => Service,
    GuestDispose = 14 => Service,
    Grant = 15 => Service,
    Revoke = 16 => Service,
    Reconcile = 17 => Service,
    Status = 18 => Actor,
    Observation = 19 => Actor,
    ClosureReport = 20 => Actor,
    RevokeAck = 21 => Actor,
    Refused = 22 => Actor,
    Journal = 23 => Actor,
    JournalReply = 24 => Service,
    GuestReady = 25 => Service,
    Produce = 26 => Actor,
    ProduceReply = 27 => Service,
    Media = 28 => Actor,
    MediaReply = 29 => Service,
}

impl Verb {
    /// Verbs that answer an outstanding request (they retire one pending slot).
    const fn is_reply(self) -> bool {
        matches!(
            self,
            Self::Challenge
                | Self::Enrolled
                | Self::Status
                | Self::Observation
                | Self::ClosureReport
                | Self::RevokeAck
                | Self::Refused
                | Self::JournalReply
                | Self::ProduceReply
                | Self::MediaReply
        )
    }
}

/// The authenticated binding every frame of one session must repeat exactly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Binding {
    pub(crate) challenge: [u8; 16],
    pub(crate) installation: [u8; 16],
    pub(crate) boot: [u8; 16],
    pub(crate) invocation: [u8; 16],
}

/// Per-request scope carried with the binding.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Scope {
    pub(crate) transaction: [u8; 16],
    pub(crate) operation: [u8; 16],
    pub(crate) attempt: u64,
    pub(crate) writer_generation: u64,
    pub(crate) expected_revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Frame {
    pub(crate) verb: Verb,
    pub(crate) sequence: u64,
    pub(crate) binding: Binding,
    pub(crate) scope: Scope,
    pub(crate) deadline_mono_ms: u64,
    pub(crate) body: Vec<u8>,
}

impl Frame {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        ensure!(self.body.len() <= MAX_BODY, "actor frame body too large");
        let mut out = Vec::with_capacity(HEADER + self.body.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&[VERSION, self.verb as u8, 0, 0]);
        out.extend_from_slice(&self.sequence.to_le_bytes());
        let b = self.binding;
        for id in [b.challenge, b.installation, b.boot, b.invocation] {
            out.extend_from_slice(&id);
        }
        let s = self.scope;
        out.extend_from_slice(&s.transaction);
        out.extend_from_slice(&s.operation);
        for v in [
            s.attempt,
            s.writer_generation,
            s.expected_revision,
            self.deadline_mono_ms,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        let len = u16::try_from(self.body.len())?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.body);
        Ok(out)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            (HEADER..=MAX_FRAME).contains(&bytes.len()),
            "actor frame size"
        );
        ensure!(
            &bytes[..4] == MAGIC && bytes[4] == VERSION && bytes[6..8] == [0, 0],
            "actor frame header"
        );
        let verb = Verb::from_byte(bytes[5]).ok_or_else(|| anyhow::anyhow!("actor frame verb"))?;
        let mut at = 8;
        let mut take = |n: usize| {
            let s = &bytes[at..at + n];
            at += n;
            s
        };
        let u64_ = |s: &[u8]| u64::from_le_bytes(s.try_into().expect("8 bytes"));
        let id = |s: &[u8]| -> [u8; 16] { s.try_into().expect("16 bytes") };
        let sequence = u64_(take(8));
        let binding = Binding {
            challenge: id(take(16)),
            installation: id(take(16)),
            boot: id(take(16)),
            invocation: id(take(16)),
        };
        let (transaction, operation) = (id(take(16)), id(take(16)));
        let scope = Scope {
            transaction,
            operation,
            attempt: u64_(take(8)),
            writer_generation: u64_(take(8)),
            expected_revision: u64_(take(8)),
        };
        let deadline_mono_ms = u64_(take(8));
        let len = usize::from(u16::from_le_bytes(take(2).try_into().expect("2 bytes")));
        ensure!(
            at == HEADER && bytes.len() == HEADER + len && len <= MAX_BODY,
            "actor frame length"
        );
        Ok(Self {
            verb,
            sequence,
            binding,
            scope,
            deadline_mono_ms,
            body: bytes[HEADER..].to_vec(),
        })
    }
}

/// One side's view of one authenticated connection.
pub(crate) struct Session {
    me: Role,
    binding: Binding,
    next_in: u64,
    next_out: u64,
    pending: usize,
    /// Our own unanswered requests, oldest first: `(sequence, scope, deadline)`.
    awaiting: VecDeque<(u64, Scope, u64)>,
}

impl Session {
    pub(crate) fn new(me: Role, binding: Binding) -> Result<Self> {
        ensure!(
            [binding.installation, binding.boot, binding.invocation]
                .iter()
                .chain([&binding.challenge])
                .all(|id| *id != [0; 16]),
            "actor session binding requires nonzero identities"
        );
        Ok(Self {
            me,
            binding,
            next_in: 1,
            next_out: 1,
            pending: 0,
            awaiting: VecDeque::with_capacity(MAX_PENDING),
        })
    }

    /// Builds the next outbound frame; requests count against the peer's pending cap.
    pub(crate) fn next(
        &mut self,
        verb: Verb,
        scope: Scope,
        deadline_mono_ms: u64,
        body: Vec<u8>,
    ) -> Result<Frame> {
        ensure!(verb.sender() == self.me, "actor session role confusion");
        ensure!(body.len() <= MAX_BODY, "actor frame body too large");
        let reply = verb.is_reply();
        ensure!(
            if reply {
                self.pending > 0
            } else {
                self.awaiting.len() < MAX_PENDING
            },
            "actor reply without request or own requests exceeded"
        );
        let sequence = self.next_out;
        self.next_out = sequence
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("actor sequence exhausted"))?;
        if reply {
            self.pending -= 1;
        } else {
            self.awaiting.push_back((sequence, scope, deadline_mono_ms));
        }
        Ok(Frame {
            verb,
            sequence,
            binding: self.binding,
            scope,
            deadline_mono_ms,
            body,
        })
    }

    /// Accepts one inbound frame at `now_mono_ms`, or refuses it with no state change. A
    /// reply answers the oldest own request: the same scope, a deadline no later than that
    /// request's, and received before the **request's** deadline.
    pub(crate) fn accept(&mut self, frame: &Frame, now_mono_ms: u64) -> Result<()> {
        if frame.verb.sender() == self.me {
            bail!("actor frame from own role");
        }
        ensure!(frame.binding == self.binding, "actor frame foreign binding");
        ensure!(
            frame.sequence == self.next_in,
            "actor frame stale or reordered"
        );
        ensure!(now_mono_ms < frame.deadline_mono_ms, "actor frame deadline");
        if matches!(frame.verb, Verb::Produce | Verb::Media) {
            ensure!(
                frame.scope.writer_generation == 1 && frame.scope.expected_revision == 1,
                "invalid producer header"
            );
        }
        let reply = frame.verb.is_reply();
        if reply {
            ensure!(
                self.awaiting
                    .front()
                    .is_some_and(|(_, scope, _)| *scope == frame.scope),
                "actor reply unsolicited or for another request"
            );
            ensure!(
                self.awaiting.front().is_some_and(|(_, _, deadline)| {
                    frame.deadline_mono_ms <= *deadline && now_mono_ms < *deadline
                }),
                "actor reply past its request's deadline"
            );
        } else {
            ensure!(
                self.pending < MAX_PENDING,
                "actor pending requests exceeded"
            );
        }
        self.next_in = frame
            .sequence
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("actor sequence exhausted"))?;
        if reply {
            self.awaiting.pop_front();
        } else {
            self.pending += 1;
        }
        Ok(())
    }
}

/// Writes one length-prefixed frame on a byte stream.
pub(crate) fn write_frame(out: &mut impl Write, frame: &Frame) -> Result<()> {
    let bytes = frame.encode()?;
    out.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    out.write_all(&bytes)?;
    out.flush()?;
    Ok(())
}

/// Reads one length-prefixed frame, refusing a length outside `HEADER..=MAX_FRAME` before
/// allocating it.
pub(crate) fn read_frame(input: &mut impl Read) -> Result<Frame> {
    let mut len = [0; 4];
    input.read_exact(&mut len)?;
    let len = usize::try_from(u32::from_be_bytes(len))?;
    ensure!((HEADER..=MAX_FRAME).contains(&len), "actor frame size");
    let mut bytes = vec![0; len];
    input.read_exact(&mut bytes)?;
    Frame::decode(&bytes)
}

#[cfg(test)]
#[path = "tests/protocol.rs"]
mod tests;
