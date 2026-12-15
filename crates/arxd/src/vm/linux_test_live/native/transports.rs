//! Swappable write fences for the guest monitor stream. After `Started`
//! every QMP write, flush or shutdown passes through the boot's slot; the
//! default refuses all writes. A one-shot start fence guards the Exec Go
//! `sendmsg` and each `cont` poll (A1). Reads are never fenced.
//!
//! Before `Started` (negotiation: prelaunch handshake, KVM observation,
//! `Status` and `cont`) each write/flush/shutdown poll takes the start
//! operation's shared generation section (ADR 0101 A.6) for that one poll,
//! after every guard the caller took first. Every refusal here happens before
//! any byte reaches the stream and says so ([`unwritten`]).
#![forbid(unsafe_code)]

use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    mcp::vm::linux_test_run::BootIdentity,
    service::linux_test_installed::peer::{OperationContext, use_time::effect_section},
    vm::{
        linux_test_admission::{Refusal, Result},
        qmp::test_vm_start::unwritten,
    },
};

pub(in crate::vm) trait WriteFence: Send + Sync + 'static {
    /// Called before each possible write/flush/shutdown poll; the guard
    /// lives for that one poll and drops on `Pending`. An error refuses the
    /// write with no bytes transferred.
    fn acquire(&self) -> io::Result<Box<dyn Send>>;
}

enum Slot {
    /// Pre-`cont` negotiation under the start operation's per-poll section.
    Negotiation(Option<OperationContext>),
    /// The post-`Started` default: nothing bound, every write refused.
    RefuseWrites,
    Bound(Arc<dyn WriteFence>),
}

#[derive(Default)]
struct Slots {
    live: HashMap<BootIdentity, Slot>,
    start: HashMap<BootIdentity, Arc<dyn WriteFence>>,
}

/// Per-boot write slots shared by the custody and its fenced streams.
#[derive(Clone, Default)]
pub(in crate::vm) struct StopFenceRegistry(Arc<Mutex<Slots>>);

impl StopFenceRegistry {
    /// Binds the stop fence for an exact live boot, once.
    pub(in crate::vm) fn bind(&self, boot: BootIdentity, fence: Arc<dyn WriteFence>) -> Result<()> {
        let mut slots = self.0.lock().map_err(|_| Refusal::Binding)?;
        match slots.live.get_mut(&boot) {
            Some(slot @ Slot::RefuseWrites) => {
                *slot = Slot::Bound(fence);
                Ok(())
            }
            _ => Err(Refusal::Binding),
        }
    }

    /// One-shot start fence for `boot`, consumed when start returns or fails.
    pub(in crate::vm) fn bind_start(
        &self,
        boot: BootIdentity,
        fence: Arc<dyn WriteFence>,
    ) -> Result<()> {
        let mut slots = self.0.lock().map_err(|_| Refusal::Binding)?;
        if slots.live.contains_key(&boot) || slots.start.contains_key(&boot) {
            return Err(Refusal::Binding);
        }
        slots.start.insert(boot, fence);
        Ok(())
    }

    pub(super) fn take_start(&self, boot: BootIdentity) -> Option<Arc<dyn WriteFence>> {
        self.0.lock().ok()?.start.remove(&boot)
    }

    pub(in crate::vm) fn open(
        &self,
        boot: BootIdentity,
        operation: Option<OperationContext>,
    ) -> Result<()> {
        let mut slots = self.0.lock().map_err(|_| Refusal::Binding)?;
        if slots.live.contains_key(&boot) {
            return Err(Refusal::Binding);
        }
        slots.live.insert(boot, Slot::Negotiation(operation));
        Ok(())
    }

    /// Set after a confirmed `cont` and before `Started` is returned.
    pub(super) fn refuse_writes(&self, boot: BootIdentity) {
        if let Ok(mut slots) = self.0.lock() {
            slots.live.insert(boot, Slot::RefuseWrites);
        }
    }

    pub(super) fn close(&self, boot: BootIdentity) {
        if let Ok(mut slots) = self.0.lock() {
            slots.live.remove(&boot);
        }
    }

    fn acquire(&self, boot: BootIdentity) -> io::Result<Option<Box<dyn Send>>> {
        let fence = {
            let slots = self.0.lock().map_err(|_| unwritten())?;
            match slots.live.get(&boot) {
                Some(Slot::Negotiation(operation)) => {
                    let operation = operation.clone();
                    drop(slots);
                    let section = effect_section(operation.as_ref()).map_err(|_| unwritten())?;
                    return Ok(Some(Box::new(section)));
                }
                Some(Slot::Bound(fence)) => Arc::clone(fence),
                Some(Slot::RefuseWrites) | None => return Err(unwritten()),
            }
        };
        fence.acquire().map(Some).map_err(|_| unwritten())
    }
}

/// The monitor stream as handed to `Qmp`; every write poll reads its slot.
pub(in crate::vm) struct FencedStream<S> {
    inner: S,
    boot: BootIdentity,
    slots: StopFenceRegistry,
}

impl<S> FencedStream<S> {
    pub(in crate::vm) fn new(inner: S, boot: BootIdentity, slots: StopFenceRegistry) -> Self {
        Self { inner, boot, slots }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FencedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FencedStream<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let _guard = this.slots.acquire(this.boot)?;
        Pin::new(&mut this.inner).poll_write(cx, b)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let _guard = this.slots.acquire(this.boot)?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let _guard = this.slots.acquire(this.boot)?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
