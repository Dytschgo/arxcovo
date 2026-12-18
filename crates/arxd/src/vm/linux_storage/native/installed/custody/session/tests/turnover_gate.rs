//! ADR 0100 X06 contract 3: the writer turnover gate. The shared side never waits and refuses
//! `GateClosed` while a turnover is in progress. The exclusive side waits for every shared
//! holder until its deadline, and a timeout reopens the gate with no publication change. The
//! final clear never clears or drains while a shared holder exists, even past its timeout.
#![forbid(unsafe_code)]

use super::*;
use rustix::process::getpid;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// The custody thread's `TIMEOUT`.
const TIMEOUT: Duration = Duration::from_secs(5);

fn binding(seed: u8) -> WriterBinding {
    WriterBinding {
        identity: [seed; 32],
        epoch: WriterEpoch {
            binding: [seed ^ 0x5a; 32],
            number: i64::from(seed),
        },
        journal: [0x10; 32],
        boot: [0x20; 16],
    }
}

fn published() -> PublishedWriter {
    let published = PublishedWriter::default();
    published
        .set(Some((binding(1), WriterHealth::of_pid(getpid()).unwrap())))
        .unwrap();
    published
}

fn gate_closed(result: Result<SharedTurnover>) -> bool {
    result
        .err()
        .is_some_and(|error| error.downcast_ref::<GateClosed>().is_some())
}

fn current(published: &PublishedWriter) -> Option<WriterBinding> {
    published
        .0
        .current
        .lock()
        .unwrap()
        .as_ref()
        .map(|(binding, _)| *binding)
}

#[test]
fn a_turnover_in_progress_refuses_new_shared_holders_without_waiting() {
    let published = published();
    let first = published.qualifier_shared().unwrap();
    let second = published.qualifier_shared().unwrap();
    drop((first, second));

    let exclusive = published.turn(Instant::now() + TIMEOUT).unwrap();
    let started = Instant::now();
    assert!(gate_closed(published.qualifier_shared()), "while turning");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the shared side never waits"
    );
    drop(exclusive);
    drop(published.qualifier_shared().unwrap());
}

#[test]
fn a_held_shared_side_times_the_turnover_out_and_the_gate_reopens_unchanged() {
    let published = published();
    let holder = published.qualifier_shared().unwrap();
    let error = published
        .turn(Instant::now() + Duration::from_millis(50))
        .err()
        .expect("a shared holder blocks the turnover");
    assert!(error.downcast_ref::<GateClosed>().is_none(), "{error:#}");
    assert!(
        current(&published) == Some(binding(1)),
        "no publication change"
    );
    // The timeout reopened the gate: a new shared holder is admitted again.
    drop(published.qualifier_shared().unwrap());
    drop(holder);
}

#[test]
fn the_turnover_waits_for_the_last_shared_holder_then_proceeds() {
    let published = published();
    let holder = published.qualifier_shared().unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        drop(holder);
    });
    let exclusive = published.turn(Instant::now() + TIMEOUT).unwrap();
    release.join().unwrap();
    published
        .set(Some((binding(2), WriterHealth::of_pid(getpid()).unwrap())))
        .unwrap();
    drop(exclusive);
    assert!(published.get().unwrap() == binding(2));
}

#[test]
fn the_final_clear_runs_at_once_without_a_shared_holder() {
    let published = published();
    let drained = AtomicBool::new(false);
    final_clear(&published, Instant::now() + TIMEOUT, || {
        drained.store(true, Ordering::SeqCst);
        Ok(())
    })
    .unwrap();
    assert!(drained.load(Ordering::SeqCst));
    assert!(current(&published).is_none());
    assert!(published.get().is_err(), "fenced");
    assert!(gate_closed(published.qualifier_shared()), "closed for good");
}

/// A paused journal commit holds its shared side across the final clear's timeout: nothing is
/// cleared or drained beneath it, and no new holder is admitted, until it finishes.
#[test]
fn a_shared_holder_past_the_final_clear_timeout_defers_the_clear_and_drain() {
    let published = published();
    let holder = published.qualifier_shared().unwrap();
    let drained = Arc::new(AtomicBool::new(false));
    let clear = std::thread::spawn({
        let published = published.clone();
        let drained = Arc::clone(&drained);
        move || {
            final_clear(
                &published,
                Instant::now() + Duration::from_millis(50),
                || {
                    drained.store(true, Ordering::SeqCst);
                    Ok(())
                },
            )
        }
    });
    std::thread::sleep(Duration::from_millis(300));
    assert!(!drained.load(Ordering::SeqCst), "no drain under a holder");
    assert!(
        current(&published) == Some(binding(1)),
        "no clear under a holder"
    );
    assert!(published.get().is_err(), "the fence already refuses reads");
    assert!(gate_closed(published.qualifier_shared()), "no new holder");
    assert!(!clear.is_finished(), "the clear waits for the holder");

    drop(holder);
    assert!(clear.join().unwrap().is_err());
    assert!(drained.load(Ordering::SeqCst));
    assert!(current(&published).is_none());
}

impl crate::vm::linux_storage::native::installed::InstalledStorageCustody {
    pub(in crate::vm) fn wait_for_turn(&self) -> std::thread::JoinHandle<()> {
        let writer = self.bound.get().unwrap().writer.clone();
        let copy = writer.clone();
        let by = Instant::now() + TIMEOUT;
        let task = std::thread::spawn(move || {
            let _exclusive = copy.turn(by).unwrap();
        });
        while !writer.gate().turning {
            assert!(Instant::now() < by);
            std::thread::yield_now();
        }
        task
    }

    pub(in crate::vm) fn defer_at_commit(
        &self,
        complete: std::sync::mpsc::Sender<String>,
    ) -> impl FnOnce() + Send + 'static + use<> {
        let writer = self.bound.get().unwrap().writer.clone();
        let before = writer.get().unwrap();
        move || {
            let copy = writer.clone();
            let (send, recv) = std::sync::mpsc::channel();
            let task = std::thread::spawn(move || {
                let outcome = clear_reporting(
                    &copy,
                    Instant::now() + Duration::from_millis(20),
                    || {
                        assert!(current(&copy).is_none());
                        send.send("drained".to_owned()).unwrap();
                        Ok(())
                    },
                    |message| send.send(message.to_owned()).unwrap(),
                );
                assert!(outcome.is_err());
            });
            assert!(recv.recv_timeout(TIMEOUT).unwrap().contains("deferred"));
            assert!(current(&writer) == Some(before));
            assert!(writer.get().is_err() && gate_closed(writer.qualifier_shared()));
            assert!(recv.try_recv().is_err());
            // The caller owns the journal permit until commit, so joining here
            // would deadlock. The returned receiver is checked after that permit.
            std::thread::spawn(move || {
                task.join().unwrap();
                assert_eq!(recv.recv().unwrap(), "drained");
                let message = recv.recv().unwrap();
                assert!(recv.recv().is_err());
                assert!(current(&writer).is_none() && gate_closed(writer.qualifier_shared()));
                complete.send(message).unwrap();
            });
        }
    }
}

#[test]
fn a_failed_clear_still_drains_and_retains_both_failures() {
    let published = published();
    let other = published.clone();
    assert!(
        std::thread::spawn(move || {
            let _held = other.0.current.lock().unwrap();
            panic!("poison publication");
        })
        .join()
        .is_err()
    );
    let drained = AtomicBool::new(false);
    let error = final_clear(&published, Instant::now() + TIMEOUT, || {
        assert!(!drained.swap(true, Ordering::SeqCst));
        anyhow::bail!("unconfirmed drain")
    })
    .unwrap_err();
    assert!(drained.load(Ordering::SeqCst));
    assert!(error.to_string().contains("unconfirmed drain"));
    assert!(error.chain().count() >= 2);
    assert!(published.get().is_err() && gate_closed(published.qualifier_shared()));
}
