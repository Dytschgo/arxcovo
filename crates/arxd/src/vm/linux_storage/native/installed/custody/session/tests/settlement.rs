//! Exercise an offline sweep retry through the live custody request queue.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    mcp::vm::linux_test_run::{OfflineTestVm, OwnedTestVm},
    service::{application::tests::private_temp, linux_test_installed::clock::KernelClock},
    store::vm::installed_linux::StorageWriterCustody,
    vm::{
        installed_linux_tests::Setup,
        linux_storage::{
            clone::writer::{load_claim, receipt},
            native::lease::tests::assignment,
        },
    },
};
use helper::{
    effect_wire::{Effect, PreparedStep},
    fixture,
};
use std::{cell::RefCell, fs, path::PathBuf, sync::mpsc, thread};

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Start,
    Remove(PreparedStep),
    Sync,
    DrainConfirmed,
    DrainUncertain,
}

struct SweepManager<'a> {
    store: &'a Arc<VmStore>,
    published: &'a PublishedWriter,
    assignment: Assignment,
    leaf: PathBuf,
    remove_before_disconnect: bool,
    confirm_drain: bool,
    events: Arc<Mutex<Vec<Event>>>,
    pending: RefCell<Option<fixture::Writer>>,
    worker: RefCell<Option<thread::JoinHandle<Result<()>>>>,
}

impl SessionManager for SweepManager<'_> {
    fn start(
        &self,
        target: Target,
        recovery: Option<Activation>,
        _: Instant,
    ) -> Result<WriterLink> {
        assert!(recovery.is_none());
        assert!(self.worker.borrow().is_none());
        assert_eq!(target.allocation, self.assignment.allocation);
        assert_eq!(target.scope, self.assignment.scope);
        self.events.lock().unwrap().push(Event::Start);
        let (link, writer) = fixture::pair(
            target.scope,
            Activation {
                epoch: 1,
                lease: [1; 16],
                generation: 1,
                previous_boot: None,
                cleanup: None,
            },
        );
        assert!(self.pending.replace(Some(writer)).is_none());
        Ok(link)
    }

    fn prepare(
        &self,
        _: &WriterLink,
        _: Target,
        active: Activation,
        _: Instant,
    ) -> Result<Option<GrantCandidate>> {
        use super::super::super::journal::tests::candidate;
        let mut grant = candidate(self.assignment, 53, active.generation);
        grant.pin.lease = active.lease;
        grant.facts.live_inodes = self.assignment.scope.baseline_objects;
        Ok(Some(grant))
    }

    fn bind(&self, link: &WriterLink, active: Activation, by: Instant) -> Result<()> {
        let writer = self.pending.take().unwrap().with_activation(active);
        let first = active.generation == 1;
        let remove_before_disconnect = self.remove_before_disconnect;
        let leaf = self.leaf.clone();
        let scope = self.assignment.scope.id;
        let store = Arc::clone(self.store);
        let events = Arc::clone(&self.events);
        self.worker.replace(Some(thread::spawn(move || {
            let mut disconnected = false;
            let outcome = writer.serve_interruptible(by, |work, _, _| {
                match work.effect {
                    Effect::RemovePrepared { step } => {
                        events.lock().unwrap().push(Event::Remove(step));
                        if step == PreparedStep::Vars {
                            assert_eq!(progress(&store, scope)?, 2);
                            if first {
                                assert!(leaf.is_file());
                                if remove_before_disconnect {
                                    fs::remove_file(&leaf)?;
                                }
                                disconnected = true;
                                return Ok(None);
                            }
                            assert_eq!(leaf.is_file(), !remove_before_disconnect);
                            if !remove_before_disconnect {
                                fs::remove_file(&leaf)?;
                            }
                        }
                    }
                    Effect::SyncPreparedAbsence => {
                        assert!(!leaf.exists());
                        events.lock().unwrap().push(Event::Sync);
                    }
                    _ => panic!("unexpected offline sweep effect"),
                }
                Ok(Some(Reply::Complete))
            });
            if first {
                assert!(disconnected && outcome.is_err());
                Ok(())
            } else {
                outcome
            }
        })));
        fixture::connect(link, active, by)
    }

    fn drain(&self, link: WriterLink, _: Instant) -> Result<()> {
        assert!(self.published.0.current.lock().unwrap().is_none());
        let _admission = self.store.storage_admission()?;
        self.store.read_only(|_| Ok(()))?;
        drop(link);
        self.worker.take().unwrap().join().unwrap()?;
        if self.confirm_drain {
            self.events.lock().unwrap().push(Event::DrainConfirmed);
            Ok(())
        } else {
            self.events.lock().unwrap().push(Event::DrainUncertain);
            Err(UNCONFIRMED.into())
        }
    }
}

fn progress(store: &VmStore, scope: Id) -> Result<u8> {
    store.read_only(|db| {
        Ok(db.query_row(
            "SELECT progress FROM linux_test_preparation_v1 WHERE scope_id=?1",
            [scope],
            |row| row.get(0),
        )?)
    })
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn interrupted_sweep(remove_before_disconnect: bool, confirm_drain: bool) -> Result<()> {
    let setup = Setup::open()?;
    let enrollment_fixture = Fixture::new();
    let enrollment = &enrollment_fixture.enrollment;
    let journal = enrollment.journal_binding();
    let vm = [74; 16];
    let scope_id = [75; 16];
    let scope = &setup.scope;
    let store = &setup.ctrl.share_native_store();
    let create = setup.create_and_publish_with_writer(
        vm,
        scope_id,
        19,
        StorageWriterCustody {
            journal,
            boot_id: enrollment.boot,
            binding: enrollment.binding(),
        },
    )?;
    let expiry = setup
        .ctrl
        .installed_begin_expiry(scope, create.expires_ms + 1)?;
    assert_eq!(expiry.len(), 1);
    let allocation = Allocation {
        operation: create.operation.id,
        generation: create.slots.disk.generation,
        activity: create.operation.receipt.activity_id,
        vars: create.slots.vars.key,
        key: create.slots.disk.key,
    };
    let offline = OfflineTestVm::unstarted(OwnedTestVm {
        owner: scope.owner_id,
        vm_id: vm,
        generation: allocation.generation,
        claim: scope_id,
    });
    let charge = || {
        store.read_only(|db| {
            Ok(db.query_row(
                "SELECT COALESCE(SUM(persistent + staging),0)
                 FROM vm_disk_claims WHERE activity_id=?1",
                [allocation.activity],
                |row| row.get::<_, u64>(0),
            )?)
        })
    };
    let original_charge = charge()?;
    assert!(original_charge > 0);
    let receipts = || {
        store.read_only(|db| {
            let count = db.query_row(
                "SELECT count(*) FROM linux_test_disposal_v1 WHERE vm=?1",
                [vm],
                |row| row.get::<_, u64>(0),
            )?;
            Ok((count, receipt(db, allocation, journal)?))
        })
    };
    let mut grant = assignment();
    grant.enrollment.binding = enrollment.binding();
    grant.enrollment.journal = journal;
    grant.enrollment.boot = enrollment.boot;
    let probe = grant.scope;
    grant.allocation = Some(allocation);
    grant.scope = store.read_only(|db| Ok(load_claim(db, allocation, journal)?.scope))?;
    grant.limits.objects = grant.scope.baseline_objects + 4;
    GuestLedger::open_private(store).map_err(|refusal| anyhow::anyhow!("{refusal:?}"))?;
    let clock = &PairedClock::open(Box::new(KernelClock))?;
    let published = &PublishedWriter::default();
    let events = Arc::new(Mutex::new(Vec::new()));
    let worker_events = Arc::clone(&events);
    let dir = private_temp();
    let leaf = dir.path().join("vars");
    fs::write(&leaf, b"fixture vars")?;
    let helper_leaf = leaf.clone();

    thread::scope(|threads| -> Result<()> {
        let (ready, initialized) = mpsc::sync_channel(1);
        let (queue, requests) = mpsc::sync_channel(1);
        let worker = threads.spawn(move || {
            let manager = SweepManager {
                store,
                published,
                assignment: grant,
                leaf: helper_leaf,
                remove_before_disconnect,
                confirm_drain,
                events: worker_events,
                pending: RefCell::default(),
                worker: RefCell::default(),
            };
            let mut custody = Custody {
                probe,
                owner: grant.enrollment.owner,
                store,
                enrollment,
                manager: &manager,
                slot: SessionSlot::default(),
                published,
                installed: Some((scope, clock)),
            };
            let outcome = custody.run(None, &ready, &requests, deadline());
            published.set(None)?;
            let drained = custody.slot.retire(|link| manager.drain(link, deadline()));
            outcome.and(drained)
        });
        initialized.recv_timeout(Duration::from_secs(5))??;
        let prior_epoch = published.get()?.epoch.number;
        let settle = || -> Result<(bool, bool)> {
            let (done, result) = mpsc::sync_channel(1);
            queue.send(Call {
                by: deadline(),
                request: Request::Settle(offline, done),
            })?;
            result.recv_timeout(Duration::from_secs(8))?
        };
        // An abandoned queued disposal must not even reach the sweep.
        let send = |abandon: bool| -> Result<(bool, bool)> {
            let (begin, accepted) = mpsc::sync_channel(0);
            let (done, result) = mpsc::sync_channel(1);
            queue.send(Call {
                by: deadline(),
                request: Request::Dispose(offline, published.get()?, begin, done),
            })?;
            if abandon {
                drop(accepted);
                assert!(matches!(
                    result.recv_timeout(Duration::from_secs(5)),
                    Err(mpsc::RecvTimeoutError::Disconnected)
                ));
                return Ok((false, false));
            }
            accepted.recv_timeout(Duration::from_secs(5))?;
            result.recv_timeout(Duration::from_secs(8))?
        };
        assert_eq!(send(true)?, (false, false));
        assert_eq!(progress(store, scope_id)?, 0);
        assert_eq!(charge()?, original_charge);
        assert_eq!(send(false)?, (false, false));
        assert!(published.0.current.lock().unwrap().is_none());
        assert_eq!(progress(store, scope_id)?, 2);
        assert_eq!(charge()?, original_charge);
        assert_eq!(receipts()?, (0, false));
        assert_eq!(leaf.is_file(), !remove_before_disconnect);

        if confirm_drain {
            assert_eq!(settle()?, (true, true));
            assert_eq!(published.get()?.epoch.number, prior_epoch + 1);
            assert_eq!(send(false)?, (true, true));
            let (done, confirmed) = mpsc::sync_channel(1);
            queue.send(Call {
                by: deadline(),
                request: Request::Receipt(offline, done),
            })?;
            assert!(confirmed.recv_timeout(Duration::from_secs(5))??);
            assert_eq!(receipts()?, (1, true));
            assert_eq!(charge()?, 0);
            assert_eq!(
                setup
                    .ctrl
                    .installed_get(scope, vm)?
                    .unwrap()
                    .cleanup_activity,
                Some(expiry[0].1.activity_id)
            );
        } else {
            assert!(settle().is_err());
            assert_eq!(charge()?, original_charge);
            assert_eq!(receipts()?, (0, false));
        }
        drop(queue);
        assert_eq!(worker.join().unwrap().is_ok(), confirm_drain);
        let mut expected = vec![
            Event::Start,
            Event::Remove(PreparedStep::Seed),
            Event::Remove(PreparedStep::Vars),
        ];
        if confirm_drain {
            expected.extend([
                Event::DrainConfirmed,
                Event::Start,
                Event::Remove(PreparedStep::Vars),
                Event::Remove(PreparedStep::Disk),
                Event::Remove(PreparedStep::Slot),
                Event::Sync,
                Event::DrainConfirmed,
            ]);
        } else {
            expected.push(Event::DrainUncertain);
        }
        assert_eq!(*events.lock().unwrap(), expected);
        Ok(())
    })
}

#[test]
fn interrupted_leaf_replays_before_its_successor() -> Result<()> {
    interrupted_sweep(false, true)
}

#[test]
fn same_offline_vm_retries_after_confirmed_drain_with_leaf_already_removed() -> Result<()> {
    interrupted_sweep(true, true)
}

#[test]
fn uncertain_drain_retains_the_charge_and_bars_the_successor() -> Result<()> {
    interrupted_sweep(true, false)
}
