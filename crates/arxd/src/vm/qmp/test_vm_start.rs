#![cfg_attr(not(test), allow(dead_code))]

use std::{future::poll_fn, pin::Pin, task::Poll};

use super::{
    AsyncRead, AsyncWrite, ChannelError, Command, Events, Instant, Qmp, RunStatus, Status, bounded,
    check_observation_cutoff, empty,
};
use crate::service::Shutdown;

/// A per-poll write guard refused before any byte reached the stream: a
/// provably unwritten refusal, never a possible delivery.
#[derive(Debug)]
pub(in crate::vm) struct Unwritten;

impl std::fmt::Display for Unwritten {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("write refused before any byte")
    }
}

impl std::error::Error for Unwritten {}

/// The error a write guard returns when it refuses before any byte.
#[cfg_attr(
    not(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_pointer_width = "64",
        any(target_env = "gnu", target_env = "musl")
    )),
    allow(dead_code, reason = "only the Linux fenced monitor refuses unwritten")
)]
pub(in crate::vm) fn unwritten() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, Unwritten)
}

fn is_unwritten(error: &std::io::Error) -> bool {
    matches!(error.get_ref(), Some(inner) if inner.is::<Unwritten>())
}

/// Once a write may have transferred bytes, only a verified reply before
/// cutoff proves delivery. A partial or indeterminate write closes the stream.
#[derive(Debug, Eq, PartialEq)]
pub(in crate::vm) enum ContinueError {
    Refused(ChannelError),
    Uncertain(ChannelError),
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Qmp<R, W> {
    /// The guard must stabilize the current writer through a single
    /// nonblocking I/O poll. Pending drops the guard and can only be polled
    /// again after reacquiring it. Every failure consumes the stream.
    pub(in crate::vm) async fn release_test_vm_hold<G>(
        &mut self,
        cancel: &Shutdown,
        by: Instant,
        mut acquire_writer: impl FnMut() -> Result<G, ChannelError>,
    ) -> Result<(), ContinueError> {
        let mut stream = self
            .stream
            .take()
            .ok_or(ContinueError::Refused(ChannelError::Closed))?;
        if self.started || self.installer.is_some() {
            return Err(ContinueError::Refused(ChannelError::Unexpected));
        }
        let mut issued = false;
        let result = bounded(cancel, by, async {
            check_observation_cutoff(cancel, by)?;
            let mut events = Events {
                prelaunch_only: true,
                ..Events::default()
            };
            let status: Status = stream
                .command_reply(Command::Status, &mut events, true)
                .await?;
            if status.running || status.state != RunStatus::Prelaunch {
                return Err(ChannelError::Unexpected);
            }

            let (id, frame) = stream.prepare_command(&Command::Continue)?;
            let mut remaining = frame.as_bytes();
            guarded_poll(cancel, by, &mut acquire_writer, |cx| {
                if remaining.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let Poll::Ready(result) = Pin::new(&mut stream.writer).poll_write(cx, remaining)
                else {
                    return Poll::Pending;
                };
                // A guard that refused before any byte leaves the write provably unissued.
                if result.as_ref().is_err_and(is_unwritten) {
                    return Poll::Ready(Err(ChannelError::Refused));
                }
                issued = true;
                match result {
                    Ok(0) | Err(_) => Poll::Ready(Err(ChannelError::Io)),
                    Ok(count) => {
                        remaining = &remaining[count..];
                        if remaining.is_empty() {
                            Poll::Ready(Ok(()))
                        } else {
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                    }
                }
            })
            .await?;
            guarded_poll(cancel, by, &mut acquire_writer, |cx| {
                Pin::new(&mut stream.writer)
                    .poll_flush(cx)
                    .map_err(|_| ChannelError::Io)
            })
            .await?;

            events.prelaunch_only = false;
            empty(&stream.await_reply_as(id, &mut events, true).await?)?;
            let _writer = acquire_writer()?;
            if events.guest_shutdown {
                return Err(ChannelError::Unexpected);
            }
            check_observation_cutoff(cancel, by)
        })
        .await;
        if let Err(error) = result {
            return Err(if issued {
                ContinueError::Uncertain(error)
            } else {
                ContinueError::Refused(error)
            });
        }
        self.stream = Some(stream);
        self.started = true;
        Ok(())
    }
}

async fn guarded_poll<G>(
    cancel: &Shutdown,
    by: Instant,
    acquire_writer: &mut impl FnMut() -> Result<G, ChannelError>,
    mut io: impl FnMut(&mut std::task::Context<'_>) -> Poll<Result<(), ChannelError>>,
) -> Result<(), ChannelError> {
    poll_fn(|cx| {
        check_observation_cutoff(cancel, by)?;
        let _writer = acquire_writer()?;
        let cancelled = cancel.cancel_state();
        if *cancelled {
            return Poll::Ready(Err(ChannelError::Cancelled));
        }
        if Instant::now() >= by {
            return Poll::Ready(Err(ChannelError::Timeout));
        }
        io(cx)
    })
    .await
}

#[cfg(test)]
mod tests;
