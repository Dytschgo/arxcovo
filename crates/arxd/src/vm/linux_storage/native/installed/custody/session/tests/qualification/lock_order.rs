//! ADR 0100 "Admission lock order": the reservation waits for the VM store
//! without holding the release lock, and nothing outside the store runs inside
//! one of its transactions.
use super::*;
use rustix::thread::{Pid, gettid};
use std::{
    fs,
    sync::mpsc::{self, RecvTimeoutError},
    time::Duration,
};

/// Bounds a broken run. No step below waits for it when the order holds.
const STEP: Duration = Duration::from_secs(4);

/// The kernel reports the thread asleep on a futex inside this very store, whose
/// only inline lock is the connection's.
fn waits_for_store(thread: Pid, store: &VmStore) -> bool {
    let start = std::ptr::from_ref(store).addr();
    let object = start..start + size_of::<VmStore>();
    let call = fs::read_to_string(format!("/proc/self/task/{thread}/syscall")).unwrap();
    let mut fields = call.split_ascii_whitespace();
    fields.next() == Some(&libc::SYS_futex.to_string())
        && fields
            .next()
            .and_then(|word| usize::from_str_radix(word.strip_prefix("0x")?, 16).ok())
            .is_some_and(|word| object.contains(&word))
}

fn await_store_waiter(thread: Pid, store: &VmStore) {
    let by = Instant::now() + STEP;
    while !waits_for_store(thread, store) {
        assert!(
            Instant::now() < by,
            "the reservation never waited for the store"
        );
        thread::yield_now();
    }
}

/// Takes the release database lock and the selection writer from a thread that
/// owns nothing else, as a revocation does.
fn release_lock_is_free(
    gate: Arc<ReleaseGate>,
    selection: Arc<InstalledLinuxSelection>,
) -> Result<bool, RecvTimeoutError> {
    let (taken, result) = mpsc::channel();
    thread::spawn(move || {
        let idle = gate.pending_inverse().is_none();
        let selected = selection.lock_writer().is_ok();
        let _ = taken.send(idle && selected);
    });
    result.recv_timeout(STEP)
}

#[test]
fn reservation_waits_for_the_store_while_the_release_lock_stays_free() -> Result<()> {
    const ROWS: &str = "SELECT count(*) FROM linux_test_qualification_v1";
    let setup = Setup::open()?;
    let fixture = Fixture::new();
    let store = setup.ctrl.share_native_store();
    let golden = CatalogBinding::read_back(&setup.ctrl, &setup.scope, "ubuntu-test")?;
    let custody = gettid();

    // The last helper read before the reservation parks another thread inside a
    // store transaction, then replies. A dropped `release` also ends the hold.
    let (held, occupied) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let released = Mutex::new(Some(released));
    let mut manager = probe_manager(&fixture);
    manager.hooks.outside = Some(store.clone());
    manager.hooks.on_admission = Some(Arc::new({
        let store = store.clone();
        move || {
            let released = released.lock().unwrap().take().expect("one admission read");
            let store = store.clone();
            let (entered, inside) = mpsc::channel();
            thread::spawn(move || {
                store.transact(|db| {
                    entered.send(crate::store::vm::count(db, ROWS, [])?)?;
                    let _ = released.recv();
                    Ok(())
                })
            });
            held.send(inside.recv_timeout(STEP).unwrap()).unwrap();
        }
    }));

    let (share, shared) = mpsc::channel();
    let waiting = store.clone();
    let session = thread::scope(|threads| {
        let control = threads.spawn(move || {
            let (gate, selection) = shared.recv_timeout(STEP).unwrap();
            assert_eq!(occupied.recv_timeout(STEP).unwrap(), 0, "nothing reserved");
            await_store_waiter(custody, &waiting);
            assert_eq!(
                release_lock_is_free(gate, selection),
                Ok(true),
                "the waiting reservation holds the release lock"
            );
            assert!(waits_for_store(custody, &waiting), "still waiting");
            drop(release);
        });
        let session = live_probe_with(
            &fixture,
            &manager,
            &store,
            &setup.scope,
            (golden, probe_request(PREPARATION)),
            |gate, selection, _| {
                share.send((gate.clone(), selection.clone())).unwrap();
            },
        );
        control.join().unwrap();
        session
    })?;

    // The same reservation went on once the store was free. Every later launch,
    // observation, activation, effect and drain also ran outside a transaction.
    assert_eq!(session.binding.epoch.number, 3);
    assert_eq!(manager.starts.get(), 3);
    store.read_only(|db| {
        assert_eq!(crate::store::vm::count(db, ROWS, [])?, 1);
        assert_eq!(
            ledger::reservation(db, PREPARATION)?.unwrap().phase,
            Phase::Disposed
        );
        Ok(())
    })
}
