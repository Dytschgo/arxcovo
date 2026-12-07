use super::*;

impl<C: Clock> VmController<C> {
    /// Retain an already-open fixture store so restart recovery cannot retire its boot.
    pub(crate) fn for_backup_test(store: VmStore, clock: C) -> Self {
        Self {
            store: Arc::new(store),
            policy: VmPolicy::default(),
            clock,
            gate: Mutex::default(),
            admission_closed: AtomicBool::new(false),
            sweeps: Mutex::default(),
            schedule: Mutex::default(),
            worker_binding: Arc::new(()),
        }
    }
}

struct PollClock(Mutex<ClockReading>);

impl Clock for PollClock {
    fn now(&self) -> ClockReading {
        *self.0.lock().unwrap()
    }
}

#[test]
fn operation_status_cannot_resurrect_an_expired_receipt_after_utc_rollback() {
    const NOW: i64 = 1_800_000_000_000;
    let root = crate::service::application::tests::private_temp();
    let ctl = VmController::open(
        root.path(),
        VmPolicy::default(),
        PollClock(Mutex::new(ClockReading {
            utc_ms: NOW,
            monotonic: Instant::now(),
        })),
    )
    .unwrap();
    let binding = store::Binding {
        principal: "alice",
        key: RequestId {
            key: [1; 16],
            issued_at_ms: NOW,
        },
        subject: Subject::Vm([2; 16]),
        action: Action::Start as i64,
    };
    let operation = ctl
        .store
        .transact(|db| {
            store::retry_time(db, NOW)?;
            binding.record(db, NOW, Some([2; 16]), None)
        })
        .unwrap();
    let set_utc = |utc_ms| ctl.clock.0.lock().unwrap().utc_ms = utc_ms;
    let poll = || ctl.operation_status("alice", operation.id).unwrap();
    let high_water = || {
        ctl.store
            .read_only(|db| store::count(db, "SELECT high_water_ms FROM vm_retry_clock", []))
            .unwrap()
    };
    let last_valid = NOW + RETRY_WINDOW_MS;
    set_utc(last_valid + 1);
    assert_eq!(poll().unwrap().state, Status::Pending);
    assert_eq!(high_water(), NOW);

    ctl.store
        .transact(|db| {
            store::finish(
                db,
                operation.receipt.activity_id,
                Status::Succeeded,
                NOW,
                Some(true),
            )
        })
        .unwrap();
    set_utc(last_valid);
    assert_eq!(poll().unwrap().state, Status::Succeeded);
    assert_eq!(high_water(), NOW);

    set_utc(last_valid + 1);
    assert_eq!(poll(), Err(Refusal::NotFound));
    set_utc(last_valid);
    assert_eq!(poll(), Err(Refusal::NotFound));
    assert_eq!(high_water(), last_valid + 1);
}
