//! Drive the real custody queue with the runtime's original preflight authority.
#![forbid(unsafe_code)]

use super::*;
use crate::vm::linux_storage::native::installed::custody::{Bound, InstalledStorageCustody};
use std::{sync::mpsc, thread};

struct Paused<F> {
    scope: ClaimScope,
    withdraw: Cell<Option<F>>,
}

impl<F: FnOnce()> SessionManager for Paused<F> {
    fn claim_scope(&self, index: u8, by: Instant) -> Result<Option<ClaimScope>> {
        assert_eq!(index, 0);
        self.withdraw.take().expect("one claim")();
        assert!(
            Instant::now() < by,
            "withdrawal must beat the custody deadline"
        );
        Ok(Some(self.scope))
    }

    fn drain(&self, _: WriterLink, _: Instant) -> Result<()> {
        panic!("drained the incumbent after withdrawal")
    }

    fn start(&self, _: Target, _: Option<Activation>, _: Instant) -> Result<WriterLink> {
        panic!("started a successor after withdrawal")
    }

    fn bind(&self, _: &WriterLink, _: Activation, _: Instant) -> Result<()> {
        panic!("bound a successor after withdrawal")
    }
}

impl CreateAuthority {
    pub(crate) fn assert_withdrawn_create(
        self,
        turnover: bool,
        withdraw: impl FnOnce(),
    ) -> Result<()> {
        let setup = Setup::open()?;
        let (request, session, store) = open(&setup)?;
        let by = deadline();
        assert_eq!(
            setup
                .ctrl
                .installed_create_preflight(&setup.scope, &request, |db| {
                    self.hold(Some(db), by)
                        .map_err(|_| Refusal::QualificationMissing)
                })?,
            Ok(None)
        );
        let mut host = Fixture::new();
        host.enrollment.golden_pins = request.golden.1.map(|item| item.pin);
        let scope = session.target.scope;
        let (link, helper) = fixture::pair(scope, session.activation);
        let published = PublishedWriter::bootstrapped(session.binding, link.health())?;
        let facade = InstalledStorageCustody::ledger_fixture(store.clone(), None);
        let (requests, queue) = mpsc::sync_channel(1);
        assert!(
            facade
                .bound
                .set(Bound {
                    writer: published.clone(),
                    store: store.clone(),
                    requests,
                })
                .is_ok()
        );
        let manager = Paused {
            scope: if turnover {
                ClaimScope {
                    id: [81; 16],
                    gid: 2081,
                    anchor: [82; 16],
                    ..scope
                }
            } else {
                scope
            },
            withdraw: Cell::new(Some(withdraw)),
        };
        let clock = PairedClock::open(Box::new(KernelClock))?;
        let mut custody = Custody {
            store: &store,
            owner: 1000,
            probe: ClaimScope {
                id: [71; 16],
                gid: 2021,
                anchor: [72; 16],
                ..scope
            },
            enrollment: &host.enrollment,
            manager: &manager,
            slot: SessionSlot::default(),
            published: &published,
            installed: Some((&setup.scope, &clock)),
        };
        let snapshot = || {
            store.read_only(|db| {
                session.binding.check(db)?;
                count(db, "SELECT count(*) FROM linux_test_grant_v1", [])
            })
        };
        let grants = snapshot()?;
        thread::scope(|threads| -> Result<()> {
            let peer = threads.spawn(move || {
                helper.serve(by, |_, _, _| {
                    panic!("received InspectProbe after withdrawal")
                })
            });
            fixture::connect(&link, session.activation, by)?;
            custody.slot.select(
                &store,
                session.target,
                WriterLink::check,
                |_| Ok(()),
                || Ok(link),
            )?;
            let client = threads.spawn(move || {
                assert!(facade.create_session(&request, self).is_err());
                assert!(Instant::now() < by, "request timed out instead of refusing");
            });
            custody.serve_requests(session, None, &queue)?;
            client.join().unwrap();
            assert!(manager.withdraw.take().is_none());
            assert!(published.get()? == session.binding);
            assert_eq!(snapshot()?, grants);
            custody.slot.retire(|_| Ok(()))?;
            peer.join().unwrap()
        })
    }
}

#[test]
fn turnover_sample_never_publishes_a_pending_writer() -> Result<()> {
    let setup = Setup::open()?;
    let (_, session, _store) = open(&setup)?;
    let health = super::super::super::WriterHealth::of_pid(rustix::process::getpid())?;
    let writer = PublishedWriter::bootstrapped(session.binding, health)?;
    let authority = CreateAuthority::Fixture;
    let turnover = turnover::Turnover::withdraw(&writer, session.binding, &authority, deadline())?;
    let mut next = session.binding;
    next.epoch.number += 1;
    next.identity = epoch_digest(next.epoch);
    let peer = super::super::super::WriterHealth::of_pid(rustix::process::getpid())?;
    turnover.sample(next, Some(&peer), |_| {
        assert!(writer.observed()? == next);
        assert!(writer.get().is_err());
        assert!(PublishedWriter::default().observed().is_err());
        thread::scope(|threads| {
            threads
                .spawn(|| assert!(writer.observed().is_err()))
                .join()
                .unwrap();
        });
        Ok(())
    })?;
    assert!(writer.observed().is_err());
    Ok(())
}
