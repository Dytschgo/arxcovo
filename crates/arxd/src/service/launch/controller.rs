//! The original main TID's one-slot launch controller (ADR 0101 S1, D2-2 C2).
//!
//! In an eligible activation the original main TID keeps `CAP_SETPCAP` in its permitted set
//! after the first ordinary clone and, instead of joining the ordinary thread, serves
//! exactly one slot. Requests arrive as data only — a sealed deployment-bound placement
//! (held `actor/process` leaf, held B1 image, stage pins). No request carries a prepared
//! exec, path, argument, environment or UID: the controller builds the only B1 exec itself
//! from the fixed attestor vector, an empty environment and `/dev/null` on stdio.
//!
//! A claim runs in this order and is never retried: publish `InTransition`, re-walk and
//! verify the leaf is unborn, spawn B1 into it; then, whatever happened, strip P8 on the
//! main TID, read both capability words and the bounding and ambient sets back, verify the
//! thread roster, and only then publish `Closed` and reply. A failed readback never
//! publishes `Closed`, so every later census refuses. A failed or uncertain spawn keeps any
//! pidfd it got, kills the held subtree, reaps and proves it drained. Neither a failed
//! close (strip, readback, roster or `Closed` publication) nor a failed drain is ever
//! swallowed: the refusal carries both, even when the other step succeeded, and either one
//! (including a drain for a born child whose reply was lost) ends the activation as
//! `Layout` for good. A later close that succeeds still strips P8 and publishes `Closed`
//! but never makes the activation clean again. `Close` and `Cancel` close the slot the same
//! way without spawning; the ordinary thread's return, observed through a drop guard that
//! does not depend on any port clone, ends the loop.
#![forbid(unsafe_code)]

use super::{
    eligibility::{EligibilitySink, Slot, State},
    reap,
};
use crate::service::ExitCode;
use anyhow::Result;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};

/// What a spawn attempt left behind.
pub(crate) enum Spawned<C, U> {
    /// The kernel created the child; its pidfd and leaf custody travel on.
    Born(C),
    /// The kernel never created a child.
    NeverCreated,
    /// The kernel may have created a child; any pidfd it returned is kept.
    Unknown(U),
}

/// The main TID's kernel: every privileged step of a claim, replaceable by tests.
pub(crate) trait SlotKernel {
    /// The sealed deployment-bound placement a request carries.
    type Placement: Send;
    /// A born B1's birth pidfd.
    type Child: Send;
    /// The remains of an uncertain spawn.
    type Unknown;

    /// Re-walks the held leaf and verifies it is still exclusively held and unborn.
    fn rewalk(&mut self, placement: &Self::Placement) -> Result<()>;
    /// Spawns the held B1 into the held leaf with the fixed vector, empty environment and
    /// `/dev/null` on stdio.
    fn spawn(&mut self, placement: &Self::Placement) -> Spawned<Self::Child, Self::Unknown>;
    /// Removes `CAP_SETPCAP` from this TID's effective and permitted sets and reads both
    /// words, the bounding set and the ambient set back.
    fn strip_p8(&mut self) -> Result<()>;
    /// The service roster holds only expected threads with expected credentials.
    fn verify_roster(&mut self) -> Result<()>;
    /// Kills the held subtree of a refused claim, requires a terminal receipt for any child
    /// and proves the subtree drained ([`super::reap`]).
    fn drain(
        &mut self,
        placement: Self::Placement,
        child: Option<Self::Child>,
        unknown: Option<Self::Unknown>,
    ) -> Result<()>;
}

/// A born B1 and the placement it was born into, handed off the main TID together.
pub(crate) struct Claimed<P, C> {
    pub(crate) placement: P,
    pub(crate) child: C,
}

/// The reply to one launch request.
pub(crate) enum Reply<P, C> {
    /// B1 was born and the slot is `Closed`; registration may proceed off the main TID.
    Born(Claimed<P, C>),
    /// The slot refused. `Ok` only when nothing of this request survives and the slot was
    /// proven closed; otherwise the failed close and any drain failure, never dropped.
    Refused(Result<()>),
}

enum Request<P, C> {
    Launch(P, SyncSender<Reply<P, C>>),
    Close(SyncSender<bool>),
    Cancel,
    OrdinaryReturned(ExitCode),
}

/// A port to the main TID's slot. Clones may outlive the loop; every request after it ends
/// refuses.
pub(crate) struct LaunchPort<P, C>(SyncSender<Request<P, C>>);

impl<P, C> Clone for LaunchPort<P, C> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<P: Send, C: Send> LaunchPort<P, C> {
    /// Asks the slot to launch B1 at `placement`. Requests are serialized: one claim at most.
    pub(crate) fn launch(&self, placement: P) -> Reply<P, C> {
        let (reply, answer) = sync_channel(1);
        if self.0.send(Request::Launch(placement, reply)).is_err() {
            // The loop ended; the placement was never claimed.
            return Reply::Refused(Ok(()));
        }
        answer
            .recv()
            .unwrap_or_else(|_| Reply::Refused(Err(anyhow::anyhow!("launch slot reply lost"))))
    }

    /// Closes the slot; `true` once it is `Closed` with P8 gone and read back.
    pub(crate) fn close(&self) -> bool {
        let (reply, answer) = sync_channel(1);
        self.0.send(Request::Close(reply)).is_ok() && answer.recv().unwrap_or(false)
    }

    /// Closes the slot without waiting.
    pub(crate) fn cancel(&self) {
        let _ = self.0.try_send(Request::Cancel);
    }
}

/// The ordinary thread's guard: dropping it (on return or unwind) ends the slot loop with
/// the recorded exit code, independent of any [`LaunchPort`] clone still alive.
pub(crate) struct OrdinaryGuard<P, C> {
    channel: SyncSender<Request<P, C>>,
    code: ExitCode,
}

impl<P, C> OrdinaryGuard<P, C> {
    pub(crate) fn finish(mut self, code: ExitCode) {
        self.code = code;
    }
}

impl<P, C> Drop for OrdinaryGuard<P, C> {
    fn drop(&mut self) {
        // A blocking send: the loop always drains its queue until it sees this.
        let _ = self.channel.send(Request::OrdinaryReturned(self.code));
    }
}

/// One slot's channel: the port for requesters, the guard for the ordinary thread and the
/// receiver for [`serve_slot`].
pub(crate) fn channel<P, C>() -> (LaunchPort<P, C>, OrdinaryGuard<P, C>, SlotQueue<P, C>) {
    let (send, receive) = sync_channel(1);
    (
        LaunchPort(send.clone()),
        OrdinaryGuard {
            channel: send,
            code: ExitCode::Layout,
        },
        SlotQueue(receive),
    )
}

/// The receiving end, owned by the main TID.
pub(crate) struct SlotQueue<P, C>(Receiver<Request<P, C>>);

/// Serves the slot on the original main TID until the ordinary thread returns, then
/// returns its exit code. The slot is closed before return in every case.
pub(crate) fn serve_slot<K: SlotKernel, S: EligibilitySink>(
    kernel: &mut K,
    slot: &mut Slot<S>,
    queue: &SlotQueue<K::Placement, K::Child>,
) -> ExitCode {
    // Any close or cleanup that could not be proven ends the activation as `Layout`; the
    // flag never clears, so a later successful retry cannot make it clean.
    let mut failed = false;
    loop {
        let Ok(request) = queue.0.recv() else {
            let _ = close(kernel, slot);
            return ExitCode::Layout;
        };
        match request {
            Request::Launch(placement, reply) => {
                let answer = claim(kernel, slot, placement);
                failed |= matches!(answer, Reply::Refused(Err(_)));
                if let Err(
                    TrySendError::Disconnected(Reply::Born(born))
                    | TrySendError::Full(Reply::Born(born)),
                ) = reply.try_send(answer)
                {
                    // Nobody is waiting for the child: it never registers.
                    failed |= kernel
                        .drain(born.placement, Some(born.child), None)
                        .is_err();
                }
            }
            Request::Close(reply) => {
                let closed = close(kernel, slot).is_ok();
                failed |= !closed;
                let _ = reply.try_send(closed);
            }
            Request::Cancel => {
                failed |= close(kernel, slot).is_err();
            }
            Request::OrdinaryReturned(code) => {
                // The slot is closed on every return; only an activation that never failed
                // a close or a cleanup ends with the ordinary code.
                let closed = slot.state() == State::Closed || close(kernel, slot).is_ok();
                return if closed && !failed {
                    code
                } else {
                    ExitCode::Layout
                };
            }
        }
    }
}

/// `Eligible → InTransition → Closed` without a spawn.
fn close<K: SlotKernel, S: EligibilitySink>(kernel: &mut K, slot: &mut Slot<S>) -> Result<()> {
    match slot.state() {
        State::Closed => return Ok(()),
        State::Eligible => slot.begin()?,
        State::InTransition => {}
    }
    kernel.strip_p8()?;
    kernel.verify_roster()?;
    slot.close()
}

fn claim<K: SlotKernel, S: EligibilitySink>(
    kernel: &mut K,
    slot: &mut Slot<S>,
    placement: K::Placement,
) -> Reply<K::Placement, K::Child> {
    if slot.state() != State::Eligible || slot.begin().is_err() {
        return Reply::Refused(Ok(()));
    }
    let spawned = match kernel.rewalk(&placement) {
        Ok(()) => kernel.spawn(&placement),
        Err(_) => Spawned::NeverCreated,
    };
    // Whatever the spawn did, P8 goes first, then the roster, then `Closed`.
    let closed = kernel
        .strip_p8()
        .and_then(|()| kernel.verify_roster())
        .and_then(|()| slot.close());
    match (spawned, closed) {
        (Spawned::Born(child), Ok(())) => {
            // One B1 birth, P8 stripped and read back, `Closed` published: the shipping
            // trace's `closed` success edge.
            crate::service::trace_marker::arxcovo_trace_closed();
            Reply::Born(Claimed { placement, child })
        }
        (spawned, closed) => {
            let (child, unknown) = match spawned {
                Spawned::Born(child) => (Some(child), None),
                Spawned::Unknown(unknown) => (None, Some(unknown)),
                Spawned::NeverCreated => (None, None),
            };
            let drained = kernel.drain(placement, child, unknown);
            // A failed close stays failed even when the drain succeeds, and the reverse.
            Reply::Refused(reap::join([
                closed.map_err(|error| error.context("launch slot close")),
                drained.map_err(|error| error.context("drain")),
            ]))
        }
    }
}

#[cfg(test)]
mod tests;
