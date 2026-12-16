//! A real probe-to-create turnover on the active runtime's VM store.
#![forbid(unsafe_code)]

use super::super::super::{Assignment, GrantCandidate};
use super::*;
use std::{cell::RefCell, thread};

struct Successor {
    store: Arc<VmStore>,
    writer: PublishedWriter,
    assignment: Assignment,
    pending: RefCell<Option<fixture::Writer>>,
    worker: RefCell<Option<thread::JoinHandle<Result<()>>>>,
    inspected: Arc<AtomicBool>,
}

impl Successor {
    fn unlocked(&self) -> Result<()> {
        assert!(self.writer.get().is_err());
        VmStore::without_waiting(|| self.store.transact(|_| Ok(())))
    }
}

impl SessionManager for Successor {
    fn claim_scope(&self, index: u8, _: Instant) -> Result<Option<ClaimScope>> {
        assert_eq!(index, 0);
        assert_eq!(self.writer.get()?.epoch.number, 1);
        Ok(Some(self.assignment.scope))
    }

    fn drain(&self, link: WriterLink, _: Instant) -> Result<()> {
        self.unlocked()?;
        drop(link);
        self.worker.take().unwrap().join().unwrap()
    }

    fn start(
        &self,
        target: Target,
        recovery: Option<Activation>,
        _: Instant,
    ) -> Result<WriterLink> {
        self.unlocked()?;
        assert!(recovery.is_none() && self.worker.borrow().is_none());
        let (link, worker) = fixture::pair(
            target.scope,
            Activation {
                epoch: 1,
                generation: 1,
                lease: [1; 16],
                previous_boot: None,
                cleanup: None,
            },
        );
        assert!(self.pending.replace(Some(worker)).is_none());
        Ok(link)
    }

    fn prepare(
        &self,
        _: &WriterLink,
        target: Target,
        active: Activation,
        _: Instant,
    ) -> Result<Option<GrantCandidate>> {
        self.unlocked()?;
        let mut grant = candidate(
            Assignment {
                scope: target.scope,
                ..self.assignment
            },
            53,
            active.generation,
        );
        grant.pin.lease = active.lease;
        grant.facts.live_inodes = target.scope.baseline_objects;
        Ok(Some(grant))
    }

    fn bind(&self, link: &WriterLink, active: Activation, by: Instant) -> Result<()> {
        self.unlocked()?;
        let worker = self.pending.take().unwrap().with_activation(active);
        let store = self.store.clone();
        let writer = self.writer.clone();
        let inspected = self.inspected.clone();
        let assignment = self.assignment;
        let handle = thread::spawn(move || {
            worker.serve(by, |work, files, _| {
                assert!(files.is_empty());
                assert_eq!(
                    work.effect,
                    Effect::InspectProbe {
                        check: ProbeCheck::Admission {
                            bytes: 128,
                            objects: 4
                        }
                    }
                );
                assert_eq!(active.epoch, 2);
                let binding = writer.get()?;
                assert_eq!(binding.epoch.number, active.epoch);
                // Fail immediately if the supervisor retained the connection while
                // waiting for this reply. This is a real IMMEDIATE transaction.
                VmStore::without_waiting(|| {
                    store.transact(|db| {
                        binding.check(db)?;
                        let record = SupervisorJournal(&store)
                            .current(StorageTx::within(db), active.lease)?;
                        assert_eq!(record.pin.assignment, assignment);
                        assert_eq!(record.pin.generation, active.generation);
                        assert_eq!(record.facts, work.grant);
                        Ok(())
                    })
                })?;
                assert!(!inspected.swap(true, Ordering::SeqCst));
                Ok(Reply::Complete)
            })
        });
        assert!(self.worker.replace(Some(handle)).is_none());
        fixture::connect(link, active, by)
    }
}

type Witness = Box<dyn Fn(&Connection) -> bool + Send + Sync>;

impl CreateAuthority {
    pub(crate) fn assert_live_turnover(&self, observe: impl FnOnce(Witness)) -> Result<()> {
        let Self::Live { runtime, .. } = self else {
            panic!("live authority required")
        };
        let store = runtime.controller.share_native_store();
        GuestLedger::open_private(&store).map_err(|_| UNCONFIRMED)?;
        let golden = runtime
            .controller
            .installed_sealed_golden(&runtime.scope)?
            .unwrap();
        let mut host = Fixture::new();
        let enrollment = &mut host.enrollment;
        enrollment.golden_pins = golden.1.map(|item| item.pin);
        let mut next = assignment();
        next.enrollment.journal = enrollment.journal_binding();
        next.enrollment.binding = enrollment.binding();
        next.enrollment.boot = enrollment.boot;
        let manager = Successor {
            store: store.clone(),
            writer: PublishedWriter::default(),
            assignment: next,
            pending: RefCell::default(),
            worker: RefCell::default(),
            inspected: Arc::default(),
        };
        let clock = PairedClock::open(Box::new(KernelClock))?;
        let mut custody = Custody {
            store: &store,
            owner: next.enrollment.owner,
            probe: ClaimScope {
                id: [71; 16],
                gid: 2021,
                anchor: [72; 16],
                ..next.scope
            },
            enrollment,
            manager: &manager,
            slot: SessionSlot::default(),
            published: &manager.writer,
            installed: Some((&runtime.scope, &clock)),
        };
        let by = deadline();
        let mut session = custody.bootstrap(None, by)?;
        let prior = session;
        assert_eq!(prior.activation.epoch, 1);
        assert!(manager.writer.get()? == prior.binding);
        let writer = manager.writer.clone();
        let pending = Arc::new(AtomicBool::new(false));
        let sampled = pending.clone();
        observe(Box::new(move |db| {
            let Ok(binding) = writer.observed() else {
                return false;
            };
            if binding.check(db).is_err() {
                return false;
            }
            if binding.epoch.number == 2 && writer.get().is_err() {
                sampled.store(true, Ordering::SeqCst);
            }
            true
        }));
        let admission = custody.admit(
            &mut session,
            Input {
                store: store.clone(),
                disk: runtime.effects.clone_disk_claim(),
                golden,
            },
            self,
            by,
        )?;
        assert!(pending.load(Ordering::SeqCst));
        assert!(manager.inspected.load(Ordering::SeqCst));
        assert_eq!(session.target.scope, next.scope);
        assert_eq!(session.activation.epoch, prior.activation.epoch + 1);
        assert_eq!(
            session.activation.generation,
            prior.activation.generation + 1
        );
        assert_ne!(session.activation.lease, prior.activation.lease);
        assert!(manager.writer.get()? == session.binding);
        store.read_only(|db| {
            assert!(prior.binding.check(db).is_err());
            assert_eq!(
                active_grant(&SupervisorJournal(&store), db, &session)?,
                admission.grant
            );
            Ok(())
        })?;
        drop(admission);
        manager.writer.set(None)?;
        custody.slot.retire(|link| manager.drain(link, by))
    }
}
