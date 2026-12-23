//! Pre-reservation recovery (ADR 0096 addition, 2026-12-23): a registered boot whose Start was
//! refused before any reservation committed is released only by atomically cancelling its
//! durable, unused reservation permission. The actor's reply is never the proof; a delayed
//! reservation for the cancelled boot loses and is charged nothing. A contradicted permission
//! releases nothing and never reaches the actor.
#![forbid(unsafe_code)]

use super::*;
use crate::vm::linux_test_admission::native::{ledger::GuestLedger, tests::close_unlaunched};

/// How the actor answers the service's release request for a boot it never reserved.
#[derive(Clone, Copy)]
enum Refusing {
    /// The session failed (transport, frame, deadline or actor death).
    Transport,
    /// A reply that is not a status disposition.
    WrongVerb,
    /// A status body that is not a guest reply.
    Malformed,
    /// The actor claims a release, but the service ledger holds no record for the boot.
    ClaimsReleased,
    /// The actor's Release never returns: calling it at all fails the test.
    NeverReleases,
}

impl ActorRpc for Refusing {
    fn call(
        &self,
        verb: Verb,
        _: Scope,
        _: Vec<u8>,
        _: Duration,
        _: Option<&dyn JournalServer>,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        match self {
            Self::Transport => anyhow::bail!("actor session lost"),
            Self::WrongVerb => Ok((Verb::Observation, b"\"Released\"".to_vec())),
            Self::Malformed => Ok((Verb::Status, b"{".to_vec())),
            Self::ClaimsReleased => Ok((Verb::Status, b"\"Released\"".to_vec())),
            Self::NeverReleases => panic!("{verb:?} reached the actor for an unused boot"),
        }
    }
    fn control(
        &self,
        _: Verb,
        _: Scope,
        _: Vec<u8>,
        _: Duration,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        anyhow::bail!("no control lane in this fixture")
    }
    fn alive(&self) -> bool {
        !matches!(self, Self::Transport)
    }
}

fn refusing_proxy(fx: &Fx, rpc: Refusing) -> ActorBackendProxy {
    proxy_over(fx, Arc::new(rpc))
}

fn proxy_over(fx: &Fx, rpc: Arc<dyn ActorRpc>) -> ActorBackendProxy {
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let server = Arc::clone(&fx.server);
    ActorBackendProxy::new(
        rpc,
        Arc::new(UnissuedGrants),
        (server.clone(), server),
        Arc::new(UnsettledStorage),
        clock,
    )
}

/// An actor that answers every request `Released` and counts each one that reaches it.
#[derive(Default)]
struct CountingRelease(std::sync::atomic::AtomicUsize);

impl CountingRelease {
    fn calls(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl ActorRpc for CountingRelease {
    fn call(
        &self,
        _: Verb,
        _: Scope,
        _: Vec<u8>,
        _: Duration,
        _: Option<&dyn JournalServer>,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok((Verb::Status, b"\"Released\"".to_vec()))
    }
    fn control(
        &self,
        _: Verb,
        _: Scope,
        _: Vec<u8>,
        _: Duration,
    ) -> anyhow::Result<(Verb, Vec<u8>)> {
        anyhow::bail!("no control lane in this fixture")
    }
    fn alive(&self) -> bool {
        true
    }
}

/// Reserves `fx`'s boot and closes its attempt unlaunched: the ordinary closed record.
fn reserve_and_close(fx: &Fx) {
    let rec = record(fx.reserve(vec![fx.leaf()]));
    let ledger = GuestLedger::open_private(&fx.store).unwrap();
    close_unlaunched(&ledger, &fx.auth, rec, None);
}

fn recover(
    rt: &tokio::runtime::Runtime,
    p: &ActorBackendProxy,
    boot: BootIdentity,
) -> Option<ReleaseEvidence> {
    rt.block_on(p.recover(boot, TokioInstant::now() + Duration::from_secs(5)))
}

/// The boot epoch is registered and the Start accepted, then the actor refuses (or dies) before
/// the attempt row exists. The service releases exactly that boot, once its own permission is
/// cancelled; the reservation it could have made can no longer commit or charge.
#[test]
fn prepare_refusal_releases_exact_registered_boot() {
    let rt = runtime();
    let shapes = [
        Refusing::Transport,
        Refusing::WrongVerb,
        Refusing::Malformed,
        Refusing::ClaimsReleased,
    ];
    for (salt, rpc) in (0x41u8..).zip(shapes) {
        let fx = Fx::new(salt);
        let (p, boot) = (refusing_proxy(&fx, rpc), fx.req.query.boot);
        assert!(!fx.charged(), "no attempt row before the refusal");
        let mut other = boot;
        other.boot_id[0] ^= 1;
        assert!(
            recover(&rt, &p, other).is_none(),
            "only the registered boot"
        );
        let ev = recover(&rt, &p, boot);
        assert_eq!(
            ev.map(ReleaseEvidence::boot),
            Some(boot),
            "release evidence for the exact registered boot"
        );
        // A delayed reservation for the cancelled boot loses: no record, no charge, no lease.
        assert!(matches!(fx.reserve(vec![fx.leaf()]), JournalReply::Refused));
        assert!(!fx.charged(), "nothing reserved after the cancellation");
        assert!(!fx.server.running(&boot) && !fx.server.closed(&boot));
        // Recovery is idempotent: the same proof again, still nothing charged.
        assert_eq!(
            recover(&rt, &p, boot).map(ReleaseEvidence::boot),
            Some(boot)
        );
        assert!(!fx.charged());
    }
}

/// The service releases an unused boot from its own ledger first: an actor whose Release would
/// never return is never even asked.
#[test]
fn release_rpc_never_returns() {
    let (fx, rt) = (Fx::new(0x4b), runtime());
    let (p, boot) = (
        refusing_proxy(&fx, Refusing::NeverReleases),
        fx.req.query.boot,
    );
    let ev = rt.block_on(p.force_reap(boot, TokioInstant::now() + Duration::from_secs(2)));
    assert_eq!(ev.map(ReleaseEvidence::boot), Some(boot));
    assert!(matches!(fx.reserve(vec![fx.leaf()]), JournalReply::Refused));
    assert!(!fx.charged());
}

/// Control: an ordinary attempt that reserved and closed still releases only through the
/// actor's `Released` and the ledger's closed record; the local path never cancels it.
#[test]
fn ordinary_clean_stop_control() {
    let (fx, rt) = (Fx::new(0x4c), runtime());
    let boot = fx.req.query.boot;
    let rec = record(fx.reserve(vec![fx.leaf()]));
    let ledger = GuestLedger::open_private(&fx.store).unwrap();
    close_unlaunched(&ledger, &fx.auth, rec, None);
    let reserved = fx.server.cancel_unreserved(&boot, later());
    assert_eq!(reserved, LocalCancel::NotCancelled);
    let silent = refusing_proxy(&fx, Refusing::Transport);
    assert!(recover(&rt, &silent, boot).is_none(), "no actor release");
    let p = refusing_proxy(&fx, Refusing::ClaimsReleased);
    assert_eq!(
        recover(&rt, &p, boot).map(ReleaseEvidence::boot),
        Some(boot)
    );
    let reserved = fx.server.cancel_unreserved(&boot, later());
    assert_eq!(reserved, LocalCancel::NotCancelled);
}

/// The reservation committed (attempt row and spent permit), then its reply was lost and the
/// actor died: only ordinary attempt reconciliation applies; cancellation refuses every time.
#[test]
fn reservation_commit_lost_reply_never_cancels() {
    let (fx, rt) = (Fx::new(0x45), runtime());
    let (p, boot) = (refusing_proxy(&fx, Refusing::Transport), fx.req.query.boot);
    let rec = record(fx.reserve(vec![fx.leaf()]));
    for _ in 0..2 {
        assert!(
            recover(&rt, &p, boot).is_none(),
            "a reserved permit is never cancelled"
        );
        let reserved = fx.server.cancel_unreserved(&boot, later());
        assert_eq!(reserved, LocalCancel::NotCancelled);
    }
    assert!(fx.charged(), "the committed attempt keeps its charge");
    let read = JournalCall::Read(wire_query(&fx.req.query).unwrap());
    assert_eq!(
        record(fx.serve(&read, Vec::new())),
        rec,
        "the record is untouched"
    );
}

/// Through the service's own ledger, in both orders: exactly one transition wins. A
/// cancellation past its cutoff commits nothing.
#[test]
fn cancel_and_reserve_are_mutually_exclusive_in_the_service_ledger() {
    let fx = Fx::new(0x46);
    let cancelled = fx.server.cancel_unreserved(&fx.req.query.boot, later());
    assert_eq!(cancelled, LocalCancel::Cancelled);
    assert!(matches!(fx.reserve(vec![fx.leaf()]), JournalReply::Refused));
    assert!(!fx.charged(), "the delayed reservation reached no charge");

    let fx = Fx::new(0x47);
    record(fx.reserve(vec![fx.leaf()]));
    let reserved = fx.server.cancel_unreserved(&fx.req.query.boot, later());
    assert_eq!(reserved, LocalCancel::NotCancelled);
    assert!(fx.charged());

    // A missed cutoff is transient: nothing cancelled, never labelled a contradiction.
    let fx = Fx::new(0x48);
    let late = fx
        .server
        .cancel_unreserved(&fx.req.query.boot, Instant::now());
    assert_eq!(late, LocalCancel::NotCancelled);
    let reserved = record(fx.reserve(vec![fx.leaf()]));
    assert_eq!(
        reserved.phase,
        AttemptPhase::Reserved,
        "nothing was cancelled"
    );
}

/// A boot registered before V26 has no permit. An absent attempt and an empty leaf prove
/// nothing: it stays quarantined, and no permit is ever backfilled.
#[test]
fn missing_or_conflicting_permission_stays_quarantined() {
    let rt = runtime();
    let fx = Fx::new(0x49);
    fx.store
        .transact(|db| Ok(db.execute("DELETE FROM linux_test_start_permit_v1", [])?))
        .unwrap();
    let (p, boot) = (
        refusing_proxy(&fx, Refusing::ClaimsReleased),
        fx.req.query.boot,
    );
    assert!(recover(&rt, &p, boot).is_none());
    assert!(
        recover(&rt, &p, boot).is_none(),
        "still nothing after a retry"
    );
    assert!(matches!(fx.reserve(vec![fx.leaf()]), JournalReply::Refused));
    assert!(!fx.charged());
    // Another owner, claim or generation for the same boot id contradicts the boot's permit:
    // nothing releases it.
    let fx = Fx::new(0x4a);
    let p = refusing_proxy(&fx, Refusing::Transport);
    for field in 0..3 {
        let mut other = fx.req.query.boot;
        match field {
            0 => other.vm.owner[0] ^= 1,
            1 => other.vm.claim[0] ^= 1,
            _ => other.vm.generation[0] ^= 1,
        }
        assert!(recover(&rt, &p, other).is_none());
    }
    // A writer turnover the service's grant has not followed never cancels. It is transient
    // (the grant is stale), never labelled a contradiction.
    seed_writer(&fx.store, 2, [0xbb; 32]);
    assert!(recover(&rt, &p, fx.req.query.boot).is_none());
    let stale = fx.server.cancel_unreserved(&fx.req.query.boot, later());
    assert_eq!(stale, LocalCancel::NotCancelled);
}

/// Quarantined: a pending permit registered on another host boot. Fixture-only: the writer row
/// is rewritten to stand in for the successor boot's writer; that is not a recovery path. The
/// service refuses, writes nothing and the permit, run and allocation stay as evidence.
#[test]
fn host_reboot_pending_permit_stays_quarantined() {
    let (fx, rt) = (Fx::new(0x4d), runtime());
    let boot = fx.req.query.boot;
    fx.store
        .transact(
            |db| Ok(db.execute("UPDATE linux_test_writer_v1 SET boot_id=?1", [[0x77u8; 16]])?),
        )
        .unwrap();
    let p = refusing_proxy(&fx, Refusing::ClaimsReleased);
    for _ in 0..2 {
        assert!(recover(&rt, &p, boot).is_none());
    }
    let state: i64 = fx
        .store
        .read_only(|db| {
            Ok(
                db.query_row("SELECT state FROM linux_test_start_permit_v1", [], |r| {
                    r.get(0)
                })?,
            )
        })
        .unwrap();
    assert_eq!(state, 1, "the pending permit is kept as evidence");
    assert!(!fx.charged());
}

/// A contradicted cancellation is its own result, never "not cancelled": the actor's Release is
/// never called and no release evidence is minted, even where the actor would answer `Released`
/// and a closed attempt exists. Fixture-only tamper: the trigger forbids moving a reserved permit
/// to cancelled, so the row is swapped through a temporary table (no product path writes this).
/// Control: an ordinary reserved, closed boot keeps the unchanged actor route.
#[test]
fn contradicted_cancellation_never_reaches_the_actor() {
    let rt = runtime();
    let counting = |fx: &Fx| {
        let rpc = Arc::new(CountingRelease::default());
        (proxy_over(fx, rpc.clone()), rpc)
    };

    let fx = Fx::new(0x4e);
    let boot = fx.req.query.boot;
    reserve_and_close(&fx);
    let (p, actor) = counting(&fx);
    assert_eq!(
        recover(&rt, &p, boot).map(ReleaseEvidence::boot),
        Some(boot)
    );
    assert_eq!(actor.calls(), 1, "a reserved boot keeps the actor route");

    // The same closed attempt, with its permit now reading cancelled: contradicted.
    let fx = Fx::new(0x4f);
    let boot = fx.req.query.boot;
    reserve_and_close(&fx);
    fx.store
        .transact(|db| {
            Ok(db.execute_batch(
                "CREATE TEMP TABLE swapped AS SELECT * FROM linux_test_start_permit_v1;
                 DELETE FROM linux_test_start_permit_v1;
                 UPDATE swapped SET state=3, installation=NULL;
                 INSERT INTO linux_test_start_permit_v1 SELECT * FROM swapped;
                 DROP TABLE swapped;",
            )?)
        })
        .unwrap();
    assert!(
        fx.server.closed(&boot),
        "the record the actor path would use"
    );
    let contradicted = fx.server.cancel_unreserved(&boot, later());
    assert_eq!(contradicted, LocalCancel::Contradicted);
    let (p, actor) = counting(&fx);
    for _ in 0..2 {
        assert!(recover(&rt, &p, boot).is_none(), "no release evidence");
    }
    assert_eq!(
        actor.calls(),
        0,
        "a contradicted permit never reaches the actor"
    );

    // A pending permit named with another target: contradicted, and nothing is written.
    let fx = Fx::new(0x50);
    let mut other = fx.req.query.boot;
    other.vm.owner[0] ^= 1;
    let contradicted = fx.server.cancel_unreserved(&other, later());
    assert_eq!(contradicted, LocalCancel::Contradicted);
    let (p, actor) = counting(&fx);
    assert!(recover(&rt, &p, other).is_none());
    assert_eq!(
        actor.calls(),
        0,
        "a contradicted permit never reaches the actor"
    );
    let exact = fx.server.cancel_unreserved(&fx.req.query.boot, later());
    assert_eq!(exact, LocalCancel::Cancelled, "the permit was left pending");
}
