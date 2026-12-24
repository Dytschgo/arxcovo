//! Real joined-session publication, including the last fallible journal bind.
#![forbid(unsafe_code)]

mod qualify_entry;

use super::*;
use crate::service::{
    application::tests::private_temp,
    linux_test_installed::{
        authority::join_for_publication,
        native::tests::{Pinned, first},
        protocol::{Scope, Verb},
        witness::tests::Facts,
    },
    linux_test_vm_enrollment::tests::active_for_peer,
};
use crate::vm::linux_installed::{UnissuedGrants, UnsettledStorage};
use std::{
    sync::{Mutex, atomic::AtomicUsize},
    time::Duration,
};

const WRITER: [u8; 32] = [10; 32];

#[derive(Default)]
struct Calls {
    rpc: AtomicUsize,
}

impl ActorRpc for Calls {
    fn alive(&self) -> bool {
        false
    }
    fn call(
        &self,
        _: Verb,
        _: Scope,
        _: Vec<u8>,
        _: Duration,
        _: Option<&dyn JournalServer>,
    ) -> Result<(Verb, Vec<u8>)> {
        self.rpc.fetch_add(1, Ordering::SeqCst);
        anyhow::bail!("unexpected actor call")
    }
    fn control(&self, _: Verb, _: Scope, _: Vec<u8>, _: Duration) -> Result<(Verb, Vec<u8>)> {
        self.rpc.fetch_add(1, Ordering::SeqCst);
        anyhow::bail!("unexpected control call")
    }
}

fn journal() -> (Arc<dyn JournalServer>, Arc<dyn LedgerView>) {
    guest_journal_server([1; 16], [2; 16], None, Arc::new(LeafRegistry::new(42)))
}

fn staged(calls: &Arc<Calls>, slot: &Arc<ActorSlot>) -> NativeInstalledEffects {
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let live = Arc::new(ActorBackendProxy::pre_route(
        slot.clone(),
        Arc::new(UnissuedGrants),
        clock.clone(),
    ));
    live.bind_storage(Arc::new(UnsettledStorage)).unwrap();
    let mut effects = NativeInstalledEffects::with_parts(
        (Arc::new(active_for_peer(1000, 1000)), clock, calls.clone()),
        None,
        Arc::new(Pinned),
        live,
        LiveWitnesses {
            writer_identity: [0; 32],
            ..first()
        },
    )
    .unwrap();
    effects.deployment = Arc::new(Facts(WRITER));
    effects
}

#[test]
fn refresh_is_local_and_only_a_published_join_replaces_p0() {
    // Supply the systemd invocation only to the isolated test, never to sibling tests.
    const ID: &str = "49494949494949494949494949494949";
    if rustix::process::getuid().is_root() {
        return;
    }
    if std::env::var("INVOCATION_ID").as_deref() != Ok(ID) {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "service::linux_test_installed::native::compose::publication::refresh_is_local_and_only_a_published_join_replaces_p0"])
            .env("INVOCATION_ID", ID).output().unwrap();
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
            "{out:?}"
        );
        return;
    }
    let calls = Arc::<Calls>::default();
    let slot = Arc::default();
    let effects = staged(&calls, &slot);
    let refresh = || P3::refresh(&effects, journal(), QualifierHandle::refusing());
    // Hashing the debug test image can outlast the real five-second issuer-ready
    // proof. Refresh locally before each opening, then bind inside the timed join.
    let p3 = refresh().unwrap();
    let tmp = private_temp();
    let retired = Arc::default();
    let refusal = join_for_publication(tmp.path(), Arc::clone(&retired), false, |s| {
        let mut other = s.readiness()?;
        other.generation += 1;
        Ok(Witnessed::bound_to(other, p3))
    });
    assert!(refusal.is_err_and(|e| e.to_string().contains("another provisional session")));
    assert!(retired.load(Ordering::SeqCst));
    assert_eq!(effects.revocation_witnesses().writer_identity, [0; 32]);

    let p3 = refresh().unwrap();
    let tmp = private_temp();
    let retired = Arc::default();
    let (route, joined, finish_actor) =
        join_for_publication(tmp.path(), Arc::clone(&retired), false, |s| {
            Witnessed::of(s, p3)
        })
        .unwrap();
    assert_eq!(effects.revocation_witnesses().writer_identity, [0; 32]);
    let expected = joined.witness.admission.clone();
    publish(&effects, &slot, route, joined, |_| Ok(()), heartbeat).unwrap();
    assert_eq!(effects.revocation_witnesses().writer_identity, WRITER);
    assert!(
        effects.witnesses()
            == LiveWitnesses {
                custody_intact: false,
                ..expected
            }
    );
    assert_eq!(
        calls.rpc.load(Ordering::SeqCst),
        0,
        "no actor call, so no qualification"
    );
    assert!(slot.alive() && effects.custody_ready());
    assert!(effects.listener.lock().unwrap().is_some());
    assert!(effects.qualifier.lock().unwrap().is_some());
    let (actor, grants, stop) = effects.session.lock().unwrap().clone().unwrap();
    assert!(!grants.closing() && !stop.load(Ordering::SeqCst));
    assert!(!retired.load(Ordering::SeqCst));
    actor.close();
    assert!(!effects.custody_ready());
    effects.retire_route().unwrap();
    finish_actor();
    assert!(retired.load(Ordering::SeqCst) && grants.closing() && stop.load(Ordering::SeqCst));
}

fn poison<T: Send>(lock: &Mutex<T>) {
    std::thread::scope(|scope| {
        assert!(
            scope
                .spawn(|| {
                    let _held = lock.lock().unwrap();
                    panic!("fixture lock failure")
                })
                .join()
                .is_err()
        );
    });
}

#[test]
fn refusal_at_each_preparation_and_final_bind_retires_without_publication() {
    if rustix::process::getuid().is_root() {
        return;
    }
    for fault in [
        PUBLICATION_CLOSED,
        "actor listener lock",
        "actor session lock",
        "qualifier lock",
        "admission cache lock",
        "actor route already bound",
        "heartbeat",
        "route journal already bound",
    ] {
        let tmp = private_temp();
        let calls = Arc::<Calls>::default();
        let slot = Arc::default();
        let effects = staged(&calls, &slot);
        let retired = Arc::default();
        let (route, joined, finish_actor) =
            join_for_publication(tmp.path(), Arc::clone(&retired), true, |s| {
                Witnessed::of(
                    s,
                    P3 {
                        journal: journal(),
                        qualifier: QualifierHandle::refusing(),
                        admission: LiveWitnesses {
                            writer_identity: WRITER,
                            ..first()
                        },
                    },
                )
            })
            .unwrap();
        let original = effects.revocation_witnesses();
        let mut started = None;
        match fault {
            "actor listener lock" => poison(&effects.listener),
            "actor session lock" => poison(&effects.session),
            "qualifier lock" => poison(&effects.qualifier),
            "admission cache lock" => poison(&effects.last_good),
            "actor route already bound" => {
                slot.bind_after(calls.clone(), || Ok(()), || {}).unwrap()
            }
            "route journal already bound" => effects.live.bind_route_journal(journal()).unwrap(),
            _ => {}
        }
        let error = publish(
            &effects,
            &slot,
            route,
            joined,
            |refusal| {
                if fault == PUBLICATION_CLOSED {
                    publication_gate(
                        shipping_record::read(&std::fs::File::open(tmp.path())?).map(drop),
                        refusal,
                    )
                } else {
                    Ok(())
                }
            },
            |parts| {
                started = Some(parts.clone());
                ensure!(fault != "heartbeat", "heartbeat");
                heartbeat(parts)
            },
        )
        .unwrap_err();
        finish_actor();
        let evidence = error.downcast_ref::<QualifyEvidence>();
        if fault == PUBLICATION_CLOSED {
            let Some(QualifyEvidence::PublicationGateRefused {
                provisional_to_p3_ms,
                issuer_ready_to_p3_ms,
                join_to_p3_ms,
            }) = evidence
            else {
                panic!("missing post-P3 gate refusal");
            };
            assert!(join_to_p3_ms <= issuer_ready_to_p3_ms);
            assert!(issuer_ready_to_p3_ms <= provisional_to_p3_ms);
            assert!(*provisional_to_p3_ms < 10_000);
        } else {
            assert_eq!(evidence, None, "{fault}");
        }
        let message = format!("{error:#}");
        assert!(
            message.contains(fault) && message.contains("fixture retire failure"),
            "{message}"
        );
        assert!(retired.load(Ordering::SeqCst));
        assert!(!tmp.path().join("installed/service/actor.sock").exists());
        assert_eq!(
            started.is_some(),
            matches!(fault, "heartbeat" | "route journal already bound")
        );
        if let Some((actor, grants, stop)) = started {
            assert!(grants.closing() && stop.load(Ordering::SeqCst) && !actor.alive());
        }
        assert_eq!(slot.is_bound(), fault == "actor route already bound");
        assert_eq!(
            effects.custody_ready(),
            fault == "route journal already bound"
        );
        assert!(effects.revocation_witnesses() == original);
        assert_empty(&effects);
    }
}

#[test]
fn join_errors_cannot_claim_publication_even_when_the_message_matches() {
    for (error, expected) in [
        (
            anyhow!("{PUBLICATION_CLOSED} private fixture"),
            QualifyEvidence::JoinFailed {},
        ),
        (
            crate::service::launch::issuer_ready::with_cleanup(
                anyhow!(JoinExpired("issuer-ready cutoff")),
                Err(anyhow!("private cleanup detail")),
            ),
            QualifyEvidence::JoinExpired {},
        ),
    ] {
        let failure = join_failure(error);
        assert_eq!(failure.downcast_ref::<QualifyEvidence>(), Some(&expected));
    }
}

fn assert_empty(effects: &NativeInstalledEffects) {
    assert!(
        effects
            .listener
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_none()
    );
    assert!(
        effects
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_none()
    );
    assert!(
        effects
            .qualifier
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_none()
    );
}

#[test]
fn p3_hold_refuses_bad_closure_before_slot_or_admission_publication() {
    if rustix::process::getuid().is_root() {
        return;
    }
    let calls = Arc::<Calls>::default();
    let slot = Arc::default();
    let effects = staged(&calls, &slot);
    let original = effects.revocation_witnesses();
    let tmp = private_temp();
    let retired = Arc::default();
    let result = join_for_publication(tmp.path(), Arc::clone(&retired), false, |session| {
        let handle = InstalledStorageCustody::bad_closure_fixture()?;
        Witnessed::of(session, P3::refresh(&effects, journal(), handle)?)
    });
    let error = result.err().expect("closure mismatch");
    assert!(format!("{error:#}").contains("closure"), "{error:#}");
    assert!(retired.load(Ordering::SeqCst));
    assert!(!slot.is_bound() && !effects.custody_ready());
    assert!(effects.revocation_witnesses() == original);
    assert_empty(&effects);
}

#[test]
fn final_recovery_reader_outlives_slot_publication_with_a_waiting_successor() {
    // Tuple fields drop in order. The slot must already be observable when
    // this probe drops, immediately before the real recovery reader.
    struct Probe<'a>(&'a ActorSlot, &'a std::thread::JoinHandle<()>);
    impl Drop for Probe<'_> {
        fn drop(&mut self) {
            assert!(self.0.is_bound());
            assert!(!self.1.is_finished());
        }
    }

    if rustix::process::getuid().is_root() {
        return;
    }
    InstalledStorageCustody::with_qualifier(None, |dir, handle, custody, _, _| {
        let slot = Arc::default();
        let mut effects = staged(&Arc::default(), &slot);
        effects.qualifier_dir = dir.to_owned();
        let tmp = private_temp();
        let (route, joined, finish) =
            join_for_publication(tmp.path(), Arc::default(), false, |session| {
                Witnessed::of(
                    session,
                    P3 {
                        journal: journal(),
                        qualifier: handle,
                        admission: LiveWitnesses {
                            writer_identity: WRITER,
                            ..first()
                        },
                    },
                )
            })
            .unwrap();
        let actor = Arc::clone(&joined.session);
        let recovery = recover_qualifier(&effects, custody, &joined).unwrap();
        let successor = std::cell::OnceCell::new();
        publish(
            &effects,
            &slot,
            route,
            joined,
            |_| Ok(()),
            |parts| {
                let guard = recovery.publication(&*parts.0)?;
                let waiting = successor.get_or_init(|| custody.queue_qualifier_successor());
                Ok((Probe(&slot, waiting), guard))
            },
        )
        .unwrap();
        successor.into_inner().unwrap().join().unwrap();
        assert!(slot.is_bound() && actor.alive());
        assert!(recovery.publication(&*actor).is_err());
        actor.close();
        effects.retire_route().unwrap();
        finish();
    });
}

#[test]
fn cancellation_after_heartbeat_refuses_publication_with_a_live_actor() {
    if rustix::process::getuid().is_root() {
        return;
    }
    InstalledStorageCustody::with_qualifier(None, |dir, handle, custody, _, _| {
        let slot = Arc::default();
        let mut effects = staged(&Arc::default(), &slot);
        effects.qualifier_dir = dir.to_owned();
        let tmp = private_temp();
        let retired = Arc::<AtomicBool>::default();
        let (route, joined, finish) =
            join_for_publication(tmp.path(), retired.clone(), false, |session| {
                Witnessed::of(
                    session,
                    P3 {
                        journal: journal(),
                        qualifier: handle,
                        admission: LiveWitnesses {
                            writer_identity: WRITER,
                            ..first()
                        },
                    },
                )
            })
            .unwrap();
        let recovery = recover_qualifier(&effects, custody, &joined).unwrap();
        let opening_stop = AtomicBool::new(false);
        let mut started = None;
        let error = publish(
            &effects,
            &slot,
            route,
            joined,
            |_| {
                assert!(!opening_stop.load(Ordering::SeqCst));
                Ok(())
            },
            |parts| {
                heartbeat(parts)?;
                started = Some(parts.clone());
                opening_stop.store(true, Ordering::SeqCst);
                assert!(parts.0.alive());
                publication_after_heartbeat(parts, &recovery, &opening_stop)
            },
        )
        .unwrap_err();
        finish();
        assert_eq!(error.to_string(), "opening stopped");
        let (actor, grants, stop) = started.unwrap();
        assert!(stop.load(Ordering::SeqCst) && grants.closing() && !actor.alive());
        assert!(retired.load(Ordering::SeqCst));
        assert!(!slot.is_bound() && !effects.live.custody_bound());
        assert_empty(&effects);
    });
}

#[test]
fn a_short_staged_budget_expiring_between_recovery_and_final_bind_retires_the_join() {
    use crate::service::linux_test_installed::witness::{DeploymentFacts, DeploymentRecord};
    struct Short;
    impl DeploymentFacts for Short {
        fn current(&self, db: Option<&rusqlite::Connection>) -> Result<DeploymentRecord> {
            Facts(WRITER).current(db)
        }
        fn qualify_budget(&self) -> Option<Duration> {
            Some(Duration::from_millis(300))
        }
    }
    if rustix::process::getuid().is_root() {
        return;
    }
    InstalledStorageCustody::with_qualifier(None, |dir, handle, custody, _, _| {
        let calls = Arc::<Calls>::default();
        let slot = Arc::default();
        let mut effects = staged(&calls, &slot);
        effects.deployment = Arc::new(Short);
        effects.qualifier_dir = dir.to_owned();
        let original = effects.revocation_witnesses();
        let tmp = private_temp();
        let retired = Arc::<AtomicBool>::default();
        let (route, joined, finish) =
            join_for_publication(tmp.path(), retired.clone(), false, |session| {
                Witnessed::of(
                    session,
                    P3 {
                        journal: journal(),
                        qualifier: handle,
                        admission: LiveWitnesses {
                            writer_identity: WRITER,
                            ..first()
                        },
                    },
                )
            })
            .unwrap();
        let recovery = recover_qualifier(&effects, custody, &joined).unwrap();
        let result = publish(
            &effects,
            &slot,
            route,
            joined,
            |_| {
                std::thread::sleep(Duration::from_millis(310));
                Ok(())
            },
            |parts| recovery.publication(&*parts.0),
        );
        finish();
        assert!(result.is_err_and(|error| error.to_string().contains("Stale")));
        assert!(retired.load(Ordering::SeqCst));
        assert!(!slot.is_bound() && !effects.custody_ready());
        assert!(effects.revocation_witnesses() == original);
        assert_empty(&effects);
    });
}
