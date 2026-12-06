const CONT: &[u8] = b"{\"execute\":\"cont\",\"id\":3}\n";
/// Upper bound for waits in the dispatch tests. Ordering never depends on it.
const BOUND: Duration = Duration::from_secs(10);

/// Bytes waiting in the child's stdin pipe, without consuming them.
pub(super) fn queued(pipe: &OwnedHandle) -> u32 {
    let mut available = 0;
    // Peek only reports the count; a closed writer with no data is zero.
    let ok = unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &raw mut available,
            null_mut(),
        )
    };
    if ok == 0 {
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(ERROR_BROKEN_PIPE.cast_signed())
        );
        return 0;
    }
    available
}

struct Gated {
    child: Stdio,
    gate: std::sync::Arc<DispatchGate>,
    write: PipeInput,
    workers: WorkerSet,
    _read: PipeOutput,
}

/// Real pipes and the production stdin worker, with an injected clock.
fn gated(now: std::time::Instant) -> Gated {
    let (child, parent) = fixture_stdio();
    let gate = std::sync::Arc::new(DispatchGate::default());
    *gate.test.clock.lock().unwrap() = Some(now);
    let (read, write, workers) = start_stdio(parent, gate.clone()).unwrap();
    Gated {
        child,
        gate,
        write,
        workers,
        _read: read,
    }
}

fn set_clock(gate: &DispatchGate, now: std::time::Instant) {
    *gate.test.clock.lock().unwrap() = Some(now);
}

/// Parks the worker after each tracked write until the test releases it.
fn park_after_write(
    gate: &DispatchGate,
) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (reached, parked) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    *gate.test.checkpoint.lock().unwrap() = Some(Box::new(move |before_write| {
        if !before_write {
            reached.send(()).unwrap();
            released.recv_timeout(BOUND).unwrap();
        }
    }));
    (parked, release)
}

async fn state_becomes(gate: &DispatchGate, expected: Dispatch) {
    let mut watch = gate.state.subscribe();
    tokio::time::timeout(BOUND, watch.wait_for(|state| *state == expected))
        .await
        .expect("dispatch state did not settle")
        .unwrap();
}

async fn input_worker_exits(set: &WorkerSet) {
    tokio::time::timeout(BOUND, async {
        while !set.workers[1].0.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the input worker kept the child's stdin open");
}

/// Polls boot's settle future exactly once. `Pending` comes from the
/// future itself after it registered as a waiter on the gate state.
fn parks<F: std::future::Future>(future: std::pin::Pin<&mut F>) -> bool {
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    future.poll(&mut context).is_pending()
}

#[test]
fn dispatch_clock_defaults_to_live_time_and_respects_fixture_time() {
    let gate = DispatchGate::default();
    let before = std::time::Instant::now();
    let sampled = gate.now();
    let after = std::time::Instant::now();
    assert!((before..=after).contains(&sampled));

    let fixture_time = after + FRESHNESS;
    set_clock(&gate, fixture_time);
    assert_eq!(gate.now(), fixture_time);
}

#[test]
fn a_stale_cont_sample_never_arms_the_gate() {
    let base = std::time::Instant::now();
    let gate = DispatchGate::default();
    set_clock(&gate, base + FRESHNESS + Duration::from_millis(1));
    assert_eq!(gate.arm(base), Err(NativeRefusal::ReservesUnverified));
    assert_eq!(gate.current(), Dispatch::Idle);
    set_clock(&gate, base);
    gate.arm(base).unwrap();
    // A second arm while a window is open is refused.
    assert_eq!(gate.arm(base), Err(NativeRefusal::ReservesUnverified));
}

#[test]
fn installer_dispatch_cannot_write_cont_at_the_stage_deadline() {
    let base = std::time::Instant::now();
    let cutoff = base + Duration::from_millis(10);
    let gate = DispatchGate::default();
    set_clock(&gate, base);
    gate.arm_until(base, Some(cutoff)).unwrap();
    assert_eq!(gate.current(), Dispatch::Armed(cutoff));
    set_clock(&gate, cutoff);
    assert!(!gate.begin_write());
    assert_eq!(gate.current(), Dispatch::Expired);
}

#[test]
fn a_worker_waiting_for_dispatch_rechecks_the_deadline_after_the_lock() {
    use std::sync::{Arc, mpsc};

    let now = std::time::Instant::now();
    let short_window = Duration::from_millis(10);
    for (captured, deadline, decision, allowed) in [
        (
            now.checked_sub(FRESHNESS).unwrap() + short_window,
            now + FRESHNESS,
            (now + short_window)
                .checked_sub(Duration::from_millis(1))
                .unwrap(),
            true,
        ),
        (
            now.checked_sub(FRESHNESS).unwrap() + short_window,
            now + FRESHNESS,
            now + short_window,
            false,
        ),
        (
            now,
            now + Duration::from_millis(250),
            now + Duration::from_millis(250),
            false,
        ),
        (
            now,
            now + Duration::from_millis(20),
            now + Duration::from_millis(21),
            false,
        ),
    ] {
        let gate = Arc::new(DispatchGate::default());
        set_clock(&gate, now);
        gate.arm_until(captured, Some(deadline)).unwrap();
        let state = gate.state.subscribe();
        let held = state.borrow();
        let (started, waiting) = mpsc::channel();
        *gate.test.before_write_lock.lock().unwrap() = Some(started);
        let worker_gate = gate.clone();
        let worker = std::thread::spawn(move || worker_gate.begin_write());
        let attempted = waiting.recv_timeout(BOUND);
        set_clock(&gate, decision);
        drop(held);
        let permitted = worker.join().unwrap();
        attempted.unwrap();
        assert_eq!(permitted, allowed);
        assert_eq!(
            gate.current(),
            if allowed {
                Dispatch::Writing(deadline.min(captured + FRESHNESS))
            } else {
                Dispatch::Expired
            }
        );
    }
}

#[tokio::test]
async fn a_worker_rechecks_at_the_pipe_after_taking_write_permission() {
    let now = std::time::Instant::now();
    let mut io = gated(now);
    let (reached, parked) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    *io.gate.test.checkpoint.lock().unwrap() = Some(Box::new(move |before_write| {
        if before_write {
            reached.send(()).unwrap();
            released.recv_timeout(BOUND).unwrap();
        }
    }));
    io.gate.arm(now).unwrap();
    io.write.write_all(CONT).await.unwrap();
    parked.recv_timeout(BOUND).unwrap();
    assert!(matches!(io.gate.current(), Dispatch::Writing(_)));
    set_clock(&io.gate, now + FRESHNESS);
    release.send(()).unwrap();
    state_becomes(&io.gate, Dispatch::Ambiguous).await;
    input_worker_exits(&io.workers).await;
    assert_eq!(queued(&io.child.input), 0);
    io.workers
        .join(tokio::time::Instant::now() + BOUND)
        .await
        .unwrap();
}

#[test]
fn a_short_pipe_write_cannot_authorize_its_remaining_bytes_after_expiry() {
    struct ShortWrite<'a> {
        gate: &'a DispatchGate,
        deadline: std::time::Instant,
        written: Vec<u8>,
    }

    impl std::io::Write for ShortWrite<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.written.push(bytes[0]);
            set_clock(self.gate, self.deadline);
            Ok(1)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let now = std::time::Instant::now();
    let deadline = now + FRESHNESS;
    let gate = DispatchGate::default();
    set_clock(&gate, now);
    gate.arm(now).unwrap();
    assert!(gate.begin_write());
    let mut pipe = ShortWrite {
        gate: &gate,
        deadline,
        written: Vec::new(),
    };
    assert!(
        !gate
            .write_pipe(&mut pipe, CONT, &Shutdown::default())
            .unwrap()
    );
    assert_eq!(pipe.written, CONT[..1]);
}

#[tokio::test]
async fn an_expired_sample_writes_nothing_and_closes_stdin() {
    let base = std::time::Instant::now();
    let mut io = gated(base);
    io.gate.arm(base).unwrap();
    // The deadline passes before the worker reaches the pipe.
    set_clock(&io.gate, base + FRESHNESS);
    io.write.write_all(CONT).await.unwrap();
    state_becomes(&io.gate, Dispatch::Expired).await;
    input_worker_exits(&io.workers).await;
    assert_eq!(queued(&io.child.input), 0, "a `cont` reached the child");
    assert_eq!(
        io.gate.settle(BOUND).await,
        Err(NativeRefusal::ReservesUnverified)
    );
    io.workers
        .join(tokio::time::Instant::now() + BOUND)
        .await
        .unwrap();
}

/// The reviewer's interleaving: QEMU reads the bytes and acknowledges while
/// the worker is still between its write and recording the result, and
/// the deadline passes in that gap. Boot must wait, then refuse.
#[tokio::test]
async fn an_acknowledgement_before_a_late_write_is_recorded_is_refused() {
    let base = std::time::Instant::now();
    let mut io = gated(base);
    let (parked, release) = park_after_write(&io.gate);
    io.gate.arm(base).unwrap();
    io.write.write_all(CONT).await.unwrap();
    parked.recv_timeout(BOUND).unwrap();
    // The bytes are in the pipe; the worker has not recorded the write.
    assert_eq!(queued(&io.child.input) as usize, CONT.len());
    assert!(matches!(io.gate.current(), Dispatch::Writing(_)));
    // Boot observes the acknowledgement now.
    let gate = io.gate.clone();
    let mut boot = Box::pin(async move { gate.settle(BOUND).await });
    assert!(
        parks(boot.as_mut()),
        "boot decided before the worker finished its write"
    );
    set_clock(&io.gate, base + FRESHNESS);
    release.send(()).unwrap();
    assert_eq!(boot.await, Err(NativeRefusal::ReservesUnverified));
    assert_eq!(io.gate.current(), Dispatch::Ambiguous);
    input_worker_exits(&io.workers).await;
    io.workers
        .join(tokio::time::Instant::now() + BOUND)
        .await
        .unwrap();
}

#[tokio::test]
async fn an_acknowledged_cont_written_in_time_is_accepted() {
    let base = std::time::Instant::now();
    let mut io = gated(base);
    let (parked, release) = park_after_write(&io.gate);
    io.gate.arm(base).unwrap();
    io.write.write_all(CONT).await.unwrap();
    parked.recv_timeout(BOUND).unwrap();
    let gate = io.gate.clone();
    let mut boot = Box::pin(async move { gate.settle(BOUND).await });
    assert!(
        parks(boot.as_mut()),
        "boot decided before the worker finished its write"
    );
    // Completed one tick before the deadline.
    set_clock(
        &io.gate,
        (base + FRESHNESS)
            .checked_sub(Duration::from_nanos(1))
            .unwrap(),
    );
    release.send(()).unwrap();
    assert_eq!(boot.await, Ok(()));
    assert_eq!(io.gate.current(), Dispatch::Idle);
    // After startup, later commands pass through untracked.
    *io.gate.test.checkpoint.lock().unwrap() = None;
    set_clock(&io.gate, base + FRESHNESS * 10);
    io.write.write_all(CONT).await.unwrap();
    tokio::time::timeout(BOUND, async {
        while (queued(&io.child.input) as usize) < 2 * CONT.len() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("an untracked command did not reach the child");
    assert!(!io.workers.workers[1].0.is_finished());
    io.workers
        .join(tokio::time::Instant::now() + BOUND)
        .await
        .unwrap();
}
