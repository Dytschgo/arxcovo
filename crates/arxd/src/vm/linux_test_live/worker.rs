use std::{io, thread};

use tokio::{
    sync::{mpsc, oneshot},
    time::{Instant, timeout_at},
};

use crate::service::Shutdown;

pub(in crate::vm) struct Request {
    by: Instant,
    cancel: Shutdown,
}

pub(super) struct Revoke(Shutdown);

impl Drop for Revoke {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

impl Request {
    pub(super) fn new(by: Instant) -> (Self, Revoke) {
        let cancel = Shutdown::default();
        (
            Self {
                by,
                cancel: cancel.clone(),
            },
            Revoke(cancel),
        )
    }

    pub(in crate::vm) fn deadline(&self) -> Instant {
        self.by
    }

    pub(in crate::vm) fn cancel(&self) -> &Shutdown {
        &self.cancel
    }

    pub(in crate::vm) fn open(&self) -> bool {
        !self.cancel.is_cancelled() && Instant::now() < self.by
    }
}

type Job<C> = Box<dyn FnOnce(&mut C) + Send>;

pub(super) struct Worker<C> {
    queue: mpsc::Sender<Job<C>>,
}

impl<C: Send + 'static> Worker<C> {
    pub(super) fn new(mut custody: C) -> io::Result<Self> {
        let (queue, mut inbox) = mpsc::channel::<Job<C>>(16);
        thread::Builder::new()
            .name("test-vm-custody".into())
            .spawn(move || {
                while let Some(job) = inbox.blocking_recv() {
                    job(&mut custody);
                }
            })?;
        Ok(Self { queue })
    }

    pub(super) async fn call<T: Send + 'static>(
        &self,
        by: Instant,
        run: impl FnOnce(&mut C, &Request) -> T + Send + 'static,
    ) -> Option<T> {
        let (request, _revoke) = Request::new(by);
        if !request.open() {
            return None;
        }
        let (answer, reply) = oneshot::channel();
        self.queue
            .try_send(Box::new(move |custody| {
                if request.open() {
                    let _ = answer.send(run(custody, &request));
                }
            }))
            .ok()?;
        let result = timeout_at(by, reply).await.ok()?.ok()?;
        (Instant::now() < by).then_some(result)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn abandoned_queued_operation_never_dispatches() {
        let worker = Worker::new(0).unwrap();
        let (entered, start) = oneshot::channel();
        let (unblock, resume) = std::sync::mpsc::sync_channel(1);
        let by = Instant::now() + Duration::from_secs(5);
        let mut occupied = std::pin::pin!(worker.call(by, move |effects, _| {
            entered.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(4)).unwrap();
            *effects += 1;
        }));
        let mut start = std::pin::pin!(start);
        tokio::select! {
            result = &mut occupied => panic!("worker unexpectedly finished: {result:?}"),
            result = &mut start => result.unwrap(),
        }
        {
            let mut abandoned = std::pin::pin!(worker.call(by, |effects, _| *effects += 100));
            assert!(futures_util::poll!(&mut abandoned).is_pending());
        }
        unblock.send(()).unwrap();
        assert_eq!(occupied.await, Some(()));
        assert_eq!(worker.call(by, |effects, _| *effects).await, Some(1));
    }
}
