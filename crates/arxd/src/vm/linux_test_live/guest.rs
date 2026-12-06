use std::{future::poll_fn, pin::Pin, task::Poll};

use arx_guest::protocol::{MAX_FRAME, Request as GuestRequest, write_frame};
use tokio::{
    io::{AsyncReadExt, AsyncWrite},
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::{Instant, timeout_at},
};

use super::{Stream, worker::Request};
use crate::service::Shutdown;

type Frame = (Vec<u8>, Instant);

struct Exchange {
    request: Request,
    wire: Vec<u8>,
    reply: oneshot::Sender<Frame>,
}

pub(super) struct Guest {
    queue: mpsc::Sender<Exchange>,
    quit: Shutdown,
    task: JoinHandle<()>,
}

impl Guest {
    pub(super) fn monitor(mut io: Stream, live: watch::Sender<()>) -> Self {
        let (queue, mut inbox) = mpsc::channel::<Exchange>(1);
        let quit = Shutdown::default();
        let stop = quit.clone();
        let task = tokio::spawn(async move {
            let _live = live;
            loop {
                let mut unexpected = [0];
                let exchange = tokio::select! {
                    biased;
                    () = stop.cancelled() => break,
                    // A closed connection or an unsolicited byte invalidates
                    // the single-bound private protocol for this boot.
                    _ = io.read(&mut unexpected) => break,
                    exchange = inbox.recv() => exchange,
                };
                let Some(exchange) = exchange else { break };
                if !exchange.request.open() {
                    continue;
                }
                let result = tokio::select! {
                    biased;
                    () = stop.cancelled() => break,
                    () = exchange.request.cancel().cancelled() => break,
                    frame = timeout_at(exchange.request.deadline(), read_ack(&mut io, &exchange.wire, &exchange.request, &stop)) => frame,
                };
                let Ok(Some(frame)) = result else { break };
                if !exchange.request.open() || exchange.reply.send((frame, Instant::now())).is_err()
                {
                    break;
                }
            }
        });
        Self { queue, quit, task }
    }

    pub(super) fn connected(&self) -> bool {
        !self.quit.is_cancelled() && !self.queue.is_closed()
    }

    pub(super) async fn exchange(&self, message: GuestRequest, by: Instant) -> Option<Frame> {
        let (request, _revoke) = Request::new(by);
        if !request.open() {
            return None;
        }
        let mut wire = Vec::new();
        write_frame(&mut wire, &message).ok()?;
        let (reply, frame) = oneshot::channel();
        self.queue
            .try_send(Exchange {
                request,
                wire,
                reply,
            })
            .ok()?;
        let frame = timeout_at(by, frame).await.ok()?.ok()?;
        (Instant::now() < by).then_some(frame)
    }

    pub(super) fn revoke(&self) {
        self.quit.cancel();
    }

    pub(super) async fn close(&mut self, by: Instant) -> Option<()> {
        self.revoke();
        // A completed join, including cancellation or panic, has dropped the
        // monitor's transport. Only a timeout leaves a join pending.
        timeout_at(by, &mut self.task).await.ok().map(|_| ())
    }

    #[cfg(test)]
    pub(super) fn abort(&self) {
        self.task.abort();
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        self.revoke();
    }
}

async fn read_ack(
    io: &mut Stream,
    mut wire: &[u8],
    request: &Request,
    stop: &Shutdown,
) -> Option<Vec<u8>> {
    while !wire.is_empty() {
        let count = poll_fn(|context| {
            let cancelled = request.cancel().cancel_state();
            let stopped = stop.cancel_state();
            if *cancelled || *stopped || Instant::now() >= request.deadline() {
                return Poll::Ready(None);
            }
            Pin::new(&mut *io)
                .poll_write(context, wire)
                .map(std::io::Result::ok)
        })
        .await?;
        if count == 0 {
            return None;
        }
        wire = &wire[count..];
    }
    poll_fn(|context| {
        let cancelled = request.cancel().cancel_state();
        let stopped = stop.cancel_state();
        if *cancelled || *stopped || Instant::now() >= request.deadline() {
            return Poll::Ready(None);
        }
        Pin::new(&mut *io)
            .poll_flush(context)
            .map(std::io::Result::ok)
    })
    .await?;
    let mut prefix = [0; size_of::<u32>()];
    io.read_exact(&mut prefix).await.ok()?;
    let len = usize::try_from(u32::from_be_bytes(prefix)).ok()?;
    if !(1..=MAX_FRAME).contains(&len) {
        return None;
    }
    let mut frame = Vec::with_capacity(prefix.len() + len);
    frame.extend_from_slice(&prefix);
    frame.resize(prefix.len() + len, 0);
    io.read_exact(&mut frame[prefix.len()..]).await.ok()?;
    Some(frame)
}
