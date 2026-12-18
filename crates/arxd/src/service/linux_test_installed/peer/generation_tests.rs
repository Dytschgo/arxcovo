//! The shared generation state over a real sealed memfd and real `flock`s: coherent
//! monotonic decoding, the in-process permit, unlock-before-permit on unwind, the revoke
//! order (closing, drain, retired, acknowledge), drain timeouts that fence, serialized local
//! authorizations and the idle loss watch.
#![forbid(unsafe_code)]

use super::*;
use std::{
    sync::{Arc, Barrier, atomic::AtomicUsize},
    thread,
};

const GENERATION: u64 = 0x0123_4567_89ab_cdef;

fn pair() -> (GenerationWriter, GenerationReader) {
    let (writer, fd) = GenerationWriter::create(GENERATION).unwrap();
    let reader = GenerationReader::adopt(fd, writer.identity().unwrap(), GENERATION).unwrap();
    (writer, reader)
}

fn second_reader(writer: &GenerationWriter) -> GenerationReader {
    let fd = writer.cell.open_read_only().unwrap();
    GenerationReader::adopt(fd, writer.identity().unwrap(), GENERATION).unwrap()
}

#[test]
fn every_state_decodes_and_no_torn_mix_after_live_reads_live() {
    for state in GenerationState::ALL {
        assert_eq!(
            GenerationState::decode(state.word(GENERATION), GENERATION),
            Some(state)
        );
    }
    assert!(!carried(0) && !carried(u64::MAX) && carried(GENERATION));
    assert_eq!(GenerationState::decode(GENERATION, 0), None);
    // Every byte-wise mix of two consecutive states' words decodes to one of them, a later
    // state or nothing: never `Live` once any byte of `Closing` or `Retired` is in it.
    let pairs = [
        (GenerationState::Live, GenerationState::Closing),
        (GenerationState::Closing, GenerationState::Retired),
    ];
    for (from, to) in pairs {
        let (a, b) = (
            from.word(GENERATION).to_ne_bytes(),
            to.word(GENERATION).to_ne_bytes(),
        );
        for mask in 1_u16..255 {
            let mixed: Vec<u8> = (0..8)
                .map(|i| if mask & (1 << i) == 0 { a[i] } else { b[i] })
                .collect();
            let word = u64::from_ne_bytes(mixed.try_into().unwrap());
            let decoded = GenerationState::decode(word, GENERATION);
            assert!(
                decoded.is_none_or(|state| state >= to),
                "mask {mask:#x} decoded {decoded:?}"
            );
        }
    }
}

#[test]
fn a_reader_retires_on_an_incoherent_or_unknown_publication() {
    let (writer, reader) = pair();
    assert_eq!(reader.observe(), Some(GenerationState::Live));
    writer
        .cell
        .publish(GenerationState::Closing.word(GENERATION));
    assert_eq!(reader.observe(), Some(GenerationState::Closing));
    assert!(reader.retired());
    // A rollback to `Live` after `Closing` is incoherent, never a fresh `Live`.
    writer.cell.publish(GENERATION);
    let fresh = second_reader(&writer);
    assert_eq!(reader.observe(), None);
    assert!(reader.retired() && !reader.live());
    assert!(
        fresh.live(),
        "a new description adopts only the current word"
    );
    writer.cell.publish(0x5555_5555_5555_5555);
    assert_eq!(fresh.observe(), None);
    assert!(fresh.retired());
}

#[test]
fn a_reader_refuses_another_cell_or_generation_at_adoption() {
    let (writer, _) = pair();
    let id = writer.identity().unwrap();
    let fd = writer.cell.open_read_only().unwrap();
    assert!(GenerationReader::adopt(fd, (id.0, id.1 + 1, id.2), GENERATION).is_err());
    let fd = writer.cell.open_read_only().unwrap();
    assert!(GenerationReader::adopt(fd, id, GENERATION + 1).is_err());
    let fd = writer.cell.open_read_only().unwrap();
    assert!(GenerationReader::adopt(fd, id, u64::MAX).is_err());
}

#[test]
fn one_shared_section_at_a_time_and_it_moves_across_threads() {
    let (_writer, reader) = pair();
    let held = reader.section().unwrap();
    assert!(held.live());
    let busy = reader.section();
    assert!(busy.is_err(), "a second local holder would share one lock");
    assert!(!reader.retired(), "a busy permit retires nothing");
    // The section is `Send`: a worker drops it, and the next section starts afterwards.
    thread::spawn(move || drop(held)).join().unwrap();
    drop(reader.section().unwrap());
}

/// Arms the permit-release probe: another description of `writer`'s cell.
fn probe(writer: &GenerationWriter, reader: &GenerationReader) {
    let fd = writer.cell.open_read_only().unwrap();
    assert!(reader.0.probe.set((fd, Mutex::new(Vec::new()))).is_ok());
}

/// What the probe saw at each permit release: `true` once the shared lock was gone.
fn released(reader: &GenerationReader) -> Vec<bool> {
    reader.0.probe.get().unwrap().1.lock().unwrap().clone()
}

#[test]
fn unwinding_drops_the_shared_lock_before_the_permit() {
    let (writer, reader) = pair();
    probe(&writer, &reader);
    let worker = reader.clone();
    let panicked = thread::spawn(move || {
        let _section = worker.section().unwrap();
        // While the section is held, another description cannot lock exclusively.
        let held = worker.0.probe.get().unwrap();
        assert!(flock(&held.0, FlockOperation::NonBlockingLockExclusive).is_err());
        panic!("holder unwinds");
    })
    .join();
    assert!(panicked.is_err());
    // At the permit's release (on unwind) the shared lock was already gone.
    assert_eq!(released(&reader), [true]);
    // The same order on an ordinary drop.
    drop(reader.section().unwrap());
    assert_eq!(released(&reader), [true, true]);
    let started = Instant::now();
    let outcome = writer.revoke(Duration::from_secs(2), &mut || panic!("no fence"));
    assert_eq!(outcome, Revoked::Acknowledged);
    assert!(started.elapsed() < Duration::from_millis(500));
}

#[test]
fn revocation_latches_closing_drains_publishes_retired_and_keeps_the_lock() {
    let (writer, reader) = pair();
    let holder = reader.section().unwrap();
    let observer = second_reader(&writer);
    let writer = Arc::new(writer);
    let revoking = {
        let writer = Arc::clone(&writer);
        thread::spawn(move || writer.revoke(Duration::from_secs(5), &mut || panic!("no fence")))
    };
    // Closing is latched before the drain finishes: new entries already refuse.
    while writer.state() == Some(GenerationState::Live) {
        thread::yield_now();
    }
    assert!(!writer.live());
    assert_eq!(writer.state(), Some(GenerationState::Closing));
    assert!(observer.section().is_err());
    assert!(
        writer.revoked().is_none(),
        "no acknowledgement while a holder remains"
    );
    drop(holder);
    assert_eq!(revoking.join().unwrap(), Revoked::Acknowledged);
    assert_eq!(writer.state(), Some(GenerationState::Retired));
    // The exclusive lock is kept: even a fresh description is locked out.
    let late = rustix::fs::flock(
        writer.cell.open_read_only().unwrap(),
        FlockOperation::NonBlockingLockShared,
    );
    assert!(late.is_err());
    assert!(reader.section().is_err() && reader.retired());
    assert_eq!(
        writer.revoke(Duration::ZERO, &mut || panic!("idempotent")),
        Revoked::Acknowledged
    );
}

#[test]
fn a_holder_that_never_releases_is_fenced_and_never_acknowledged() {
    let (writer, reader) = pair();
    let holder = reader.section().unwrap();
    let mut fenced = 0;
    let outcome = writer.revoke(Duration::from_millis(50), &mut || fenced += 1);
    assert_eq!(outcome, Revoked::Fenced);
    assert_eq!(fenced, 1);
    // The holder is still there (a real fence kills it): admission stays closed.
    assert_eq!(writer.state(), Some(GenerationState::Closing));
    let late = writer.cell.open_read_only().unwrap();
    assert!(GenerationReader::adopt(late, writer.identity().unwrap(), GENERATION).is_err());
    assert!(!reader.live());
    drop(holder);
    assert_eq!(
        writer.revoke(Duration::from_secs(1), &mut || panic!("idempotent")),
        Revoked::Fenced
    );
}

#[test]
fn concurrent_sections_never_outlive_an_acknowledged_revocation() {
    let (writer, reader) = pair();
    let writer = Arc::new(writer);
    let active = Arc::new(AtomicUsize::new(0));
    let after_ack = Arc::new(AtomicUsize::new(0));
    let acked = Arc::new(AtomicBool::new(false));
    let start = Arc::new(Barrier::new(2));
    let worker = {
        let (reader, active, after_ack, acked, start) = (
            reader.clone(),
            Arc::clone(&active),
            Arc::clone(&after_ack),
            Arc::clone(&acked),
            Arc::clone(&start),
        );
        thread::spawn(move || {
            start.wait();
            let until = Instant::now() + Duration::from_secs(2);
            while Instant::now() < until {
                if let Ok(section) = reader.section() {
                    active.fetch_add(1, Ordering::SeqCst);
                    if acked.load(Ordering::SeqCst) {
                        after_ack.fetch_add(1, Ordering::SeqCst);
                    }
                    thread::sleep(Duration::from_micros(200));
                    active.fetch_sub(1, Ordering::SeqCst);
                    drop(section);
                } else if reader.retired() {
                    return;
                }
            }
        })
    };
    start.wait();
    thread::sleep(Duration::from_millis(20));
    let outcome = writer.revoke(Duration::from_secs(2), &mut || panic!("no fence"));
    acked.store(true, Ordering::SeqCst);
    assert_eq!(outcome, Revoked::Acknowledged);
    assert_eq!(
        active.load(Ordering::SeqCst),
        0,
        "a holder outlived the ack"
    );
    worker.join().unwrap();
    assert_eq!(
        after_ack.load(Ordering::SeqCst),
        0,
        "a section after the ack"
    );
    assert!(!reader.live());
}

#[test]
fn local_authorizations_are_serialized_with_revocation() {
    let (writer, _reader) = pair();
    let writer = Arc::new(writer);
    let until = Instant::now() + Duration::from_secs(5);
    assert_eq!(writer.authorize(until, || 7).unwrap(), 7);
    let entered = Arc::new(Barrier::new(2));
    let finished = Arc::new(AtomicBool::new(false));
    let inflight = {
        let (writer, entered, finished) = (
            Arc::clone(&writer),
            Arc::clone(&entered),
            Arc::clone(&finished),
        );
        thread::spawn(move || {
            writer
                .authorize(until, || {
                    entered.wait();
                    thread::sleep(Duration::from_millis(50));
                    finished.store(true, Ordering::SeqCst);
                })
                .unwrap();
        })
    };
    entered.wait();
    let outcome = writer.revoke(Duration::from_secs(2), &mut || panic!("no fence"));
    assert_eq!(outcome, Revoked::Acknowledged);
    assert!(
        finished.load(Ordering::SeqCst),
        "acknowledged before the in-flight authorization finished"
    );
    inflight.join().unwrap();
    assert!(writer.authorize(until, || ()).is_err());
    // An expired cutoff refuses even while live.
    let (fresh, _) = pair();
    assert!(fresh.authorize(Instant::now(), || ()).is_err());
}

/// No source lost.
const INTACT: usize = usize::MAX;

/// The five idle sources, source `i` lost once `lost` holds `i`.
fn sources(lost: &Arc<AtomicUsize>) -> IdleSources {
    let probe = |i: usize| -> Probe {
        let lost = Arc::clone(lost);
        Box::new(move || lost.load(Ordering::SeqCst) != i)
    };
    IdleSources {
        actor: probe(0),
        channel: probe(1),
        actor_monitor: probe(2),
        supervisor_monitor: probe(3),
        manager: probe(4),
    }
}

const TICK: (Duration, Duration) = (Duration::from_millis(5), Duration::from_secs(1));

#[test]
fn the_idle_watch_revokes_on_the_loss_of_each_required_source() {
    let names = [
        "actor pidfd",
        "channel",
        "actor monitor",
        "supervisor monitor",
        "manager",
    ];
    for (i, name) in names.into_iter().enumerate() {
        let (writer, reader) = pair();
        let writer = Arc::new(writer);
        let lost = Arc::new(AtomicUsize::new(INTACT));
        let watch = watch_loss(
            Arc::clone(&writer),
            sources(&lost),
            || panic!("no fence"),
            TICK,
            Latch::default(),
        )
        .unwrap();
        thread::sleep(Duration::from_millis(20));
        assert!(reader.live(), "{name}: nothing lost yet");
        lost.store(i, Ordering::SeqCst);
        assert_eq!(watch.join().unwrap(), Some(Revoked::Acknowledged), "{name}");
        assert_eq!(writer.state(), Some(GenerationState::Retired), "{name}");
        assert!(!reader.live(), "{name}");
    }
}

#[test]
fn the_idle_watch_stops_on_retirement_and_shares_a_fenced_outcome() {
    let (writer, reader) = pair();
    let stop = Latch::default();
    let lost = Arc::new(AtomicUsize::new(INTACT));
    let watch = watch_loss(
        Arc::new(writer),
        sources(&lost),
        || panic!("no fence"),
        TICK,
        stop.clone(),
    )
    .unwrap();
    stop.trip();
    assert_eq!(watch.join().unwrap(), None);
    assert!(reader.live());

    // A holder outlives the watch's drain: the watch fences once and the outcome is the
    // writer's terminal one, which retirement then receives without fencing again.
    let (writer, reader) = pair();
    let writer = Arc::new(writer);
    let holder = reader.section().unwrap();
    let fenced = Arc::new(AtomicUsize::new(0));
    let watch = {
        let fenced = Arc::clone(&fenced);
        watch_loss(
            Arc::clone(&writer),
            sources(&Arc::new(AtomicUsize::new(4))),
            move || {
                fenced.fetch_add(1, Ordering::SeqCst);
            },
            (Duration::from_millis(5), Duration::from_millis(50)),
            Latch::default(),
        )
        .unwrap()
    };
    assert_eq!(watch.join().unwrap(), Some(Revoked::Fenced));
    assert_eq!(fenced.load(Ordering::SeqCst), 1);
    assert_eq!(writer.revoked(), Some(Revoked::Fenced));
    assert_eq!(writer.state(), Some(GenerationState::Closing));
    assert_eq!(
        writer.revoke(Duration::from_secs(1), &mut || panic!("shared outcome")),
        Revoked::Fenced
    );
    drop(holder);
}

#[test]
fn simultaneous_revokers_publish_monotonically_and_share_one_outcome() {
    for _ in 0..20 {
        let (writer, _reader) = pair();
        let writer = Arc::new(writer);
        let go = Arc::new(Barrier::new(5));
        let done = Arc::new(AtomicBool::new(false));
        let observer = {
            let (writer, done) = (Arc::clone(&writer), Arc::clone(&done));
            thread::spawn(move || {
                let mut seen = Vec::new();
                while !done.load(Ordering::SeqCst) {
                    seen.push(writer.state());
                }
                seen.push(writer.state());
                seen
            })
        };
        let revokers: Vec<_> = (0..4)
            .map(|_| {
                let (writer, go) = (Arc::clone(&writer), Arc::clone(&go));
                thread::spawn(move || {
                    go.wait();
                    writer.revoke(Duration::from_secs(1), &mut || panic!("no fence"))
                })
            })
            .collect();
        go.wait();
        for revoker in revokers {
            assert_eq!(revoker.join().unwrap(), Revoked::Acknowledged);
        }
        done.store(true, Ordering::SeqCst);
        let seen = observer.join().unwrap();
        assert!(
            seen.iter().all(Option::is_some),
            "an unknown word was published"
        );
        assert!(
            seen.windows(2).all(|w| w[0] <= w[1]),
            "publication went backwards: {seen:?}"
        );
        assert_eq!(seen.last(), Some(&Some(GenerationState::Retired)));
    }
}

#[test]
fn an_authorization_held_across_a_drain_timeout_never_lets_retired_publish() {
    let (writer, reader) = pair();
    let writer = Arc::new(writer);
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(AtomicBool::new(false));
    let inflight = {
        let (writer, entered, release) = (
            Arc::clone(&writer),
            Arc::clone(&entered),
            Arc::clone(&release),
        );
        thread::spawn(move || {
            writer
                .authorize(Instant::now() + Duration::from_secs(10), || {
                    entered.wait();
                    while !release.load(Ordering::SeqCst) {
                        thread::sleep(Duration::from_millis(1));
                    }
                })
                .unwrap();
        })
    };
    entered.wait();
    // No shared section exists, so only the serial drain can hold `Retired` back.
    let mut fenced = 0;
    let outcome = writer.revoke(Duration::from_millis(50), &mut || fenced += 1);
    assert_eq!((outcome, fenced), (Revoked::Fenced, 1));
    assert_eq!(writer.state(), Some(GenerationState::Closing));
    assert!(!writer.settle(Duration::from_millis(50)));
    assert_eq!(writer.state(), Some(GenerationState::Closing));
    assert!(!reader.live());
    release.store(true, Ordering::SeqCst);
    inflight.join().unwrap();
    assert!(writer.settle(Duration::from_secs(1)));
    assert_eq!(writer.state(), Some(GenerationState::Retired));
    assert_eq!(writer.revoked(), Some(Revoked::Fenced));
}

#[test]
fn retirement_reaps_once_and_never_reports_an_unconfirmed_drain() {
    let reaps = std::cell::Cell::new(0);
    let ok = || {
        reaps.set(reaps.get() + 1);
        Ok(())
    };
    // Nothing held: revoked, reaped once, retired.
    let (writer, _reader) = pair();
    retire(Some(&writer), Duration::from_secs(1), ok).unwrap();
    assert_eq!(reaps.get(), 1);
    assert_eq!(writer.state(), Some(GenerationState::Retired));
    // A failed subtree drain is the result, never a retirement success.
    let (writer, _reader) = pair();
    let failed = retire(Some(&writer), Duration::from_secs(1), || {
        Err(anyhow::anyhow!("subtree still populated"))
    });
    assert!(failed.is_err());
    // A holder the reap does not remove: fenced (the reap runs as the fence, once) and the
    // drain stays unconfirmed, so retirement fails and `Retired` is never published.
    reaps.set(0);
    let (writer, reader) = pair();
    let holder = reader.section().unwrap();
    assert!(retire(Some(&writer), Duration::from_millis(50), ok).is_err());
    assert_eq!(reaps.get(), 1);
    assert_eq!(writer.state(), Some(GenerationState::Closing));
    // Once the holder is gone the fenced revocation settles.
    drop(holder);
    retire(Some(&writer), Duration::from_secs(1), ok).unwrap();
    assert_eq!(writer.state(), Some(GenerationState::Retired));
    assert_eq!(writer.revoked(), Some(Revoked::Fenced));
    // No generation: only the reap.
    reaps.set(0);
    retire(None, Duration::from_secs(1), ok).unwrap();
    assert_eq!(reaps.get(), 1);
}

#[test]
fn a_link_revocation_reads_its_latch_and_the_shared_state() {
    let (writer, reader) = pair();
    let latch = Latch::default();
    let revocation = link_revocation(latch.clone(), reader.clone());
    assert!(!revocation.revoked());
    latch.trip();
    assert!(revocation.revoked());
    let other = link_revocation(Latch::default(), reader);
    assert!(!other.revoked());
    writer.revoke(Duration::from_secs(1), &mut || panic!("no fence"));
    assert!(other.revoked());
}

#[test]
fn one_retirement_escalates_a_first_drain_timeout_then_confirms() {
    let (writer, reader) = pair();
    let mut held = Some(reader.section().unwrap());
    let by = Instant::now() + Duration::from_millis(40);
    retire(Some(&writer), Duration::from_millis(40), || {
        assert!(Instant::now() >= by);
        assert_eq!(writer.state(), Some(GenerationState::Closing));
        drop(held.take().unwrap());
        Ok(())
    })
    .unwrap();
    assert_eq!(writer.revoked(), Some(Revoked::Fenced));
    assert_eq!(writer.state(), Some(GenerationState::Retired));
}
