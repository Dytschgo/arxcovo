use std::{
    io,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncWrite, sink},
    time::advance,
};

use super::{ChannelError, ContinueError, Instant, Qmp, Shutdown};

const RECORDS: &[u8] = concat!(
    "{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":1,\"micro\":3},\"package\":\"\"},\"capabilities\":[]}}\r\n",
    "{\"id\":1,\"return\":{}}\r\n",
    "{\"id\":2,\"return\":{\"running\":false,\"status\":\"prelaunch\"}}\r\n",
    "{\"id\":3,\"return\":{}}\r\n",
).as_bytes();

#[derive(Default)]
struct Wire {
    calls: usize,
    continues: usize,
    pending: bool,
    partial: bool,
}

impl AsyncWrite for Wire {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.starts_with(b"{\"execute\":\"cont\"") || self.calls > 0 {
            self.calls += 1;
            if self.partial && self.calls == 1 {
                return Poll::Ready(Ok(1));
            }
            if self.pending {
                if self.calls == 1 {
                    cx.waker().wake_by_ref();
                }
                return Poll::Pending;
            }
            self.continues += 1;
        }
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test(start_paused = true)]
async fn writer_turnover_while_pending_refuses_before_continue() {
    let mut qmp = Qmp::handshake(
        RECORDS,
        Wire {
            pending: true,
            ..Wire::default()
        },
        &Shutdown::default(),
    )
    .await
    .unwrap();
    let by = Instant::now() + Duration::from_secs(1);
    let mut checks = 0;
    let result = qmp
        .release_test_vm_hold(&Shutdown::default(), by, || {
            checks += 1;
            if checks == 1 {
                Ok(())
            } else {
                Err(ChannelError::Refused)
            }
        })
        .await;
    assert_eq!(checks, 2);
    assert_eq!(result, Err(ContinueError::Refused(ChannelError::Refused)));
    assert_eq!(
        qmp.release_test_vm_hold(&Shutdown::default(), by, || Ok(()))
            .await,
        Err(ContinueError::Refused(ChannelError::Closed))
    );
}

#[tokio::test(start_paused = true)]
async fn deadline_during_pending_write_preserves_partial_uncertainty() {
    for partial in [false, true] {
        let cancel = Shutdown::default();
        let mut qmp = Qmp::handshake(
            RECORDS,
            Wire {
                partial,
                pending: true,
                ..Wire::default()
            },
            &cancel,
        )
        .await
        .unwrap();
        let by = Instant::now() + Duration::from_secs(1);
        let saw_writer = AtomicBool::new(false);
        let (result, ()) = tokio::join!(
            qmp.release_test_vm_hold(&cancel, by, || {
                saw_writer.store(true, Ordering::Relaxed);
                Ok(())
            }),
            async {
                while !saw_writer.load(Ordering::Relaxed) {
                    tokio::task::yield_now().await;
                }
                advance(Duration::from_secs(1)).await;
            }
        );
        assert_eq!(
            result,
            Err(if partial {
                ContinueError::Uncertain(ChannelError::Timeout)
            } else {
                ContinueError::Refused(ChannelError::Timeout)
            })
        );
    }
}

#[tokio::test]
async fn final_status_and_writer_allow_exactly_one_continue() {
    let cancel = Shutdown::default();
    let mut qmp = Qmp::handshake(RECORDS, Wire::default(), &cancel)
        .await
        .unwrap();
    let by = Instant::now() + Duration::from_secs(1);
    qmp.release_test_vm_hold(&cancel, by, || Ok(()))
        .await
        .unwrap();
    assert_eq!(qmp.stream.as_ref().unwrap().writer.continues, 1);
    assert_eq!(
        qmp.release_test_vm_hold(&cancel, by, || Ok(())).await,
        Err(ContinueError::Refused(ChannelError::Unexpected))
    );
}

#[tokio::test]
async fn cutoff_at_entry_refuses_without_writer() {
    let cancel = Shutdown::default();
    let mut qmp = Qmp::handshake(RECORDS, sink(), &cancel).await.unwrap();
    assert_eq!(
        qmp.release_test_vm_hold(&cancel, Instant::now(), || -> Result<(), _> {
            panic!("expired operation acquired writer")
        })
        .await,
        Err(ContinueError::Refused(ChannelError::Timeout))
    );
}
