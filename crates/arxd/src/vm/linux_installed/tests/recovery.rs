//! Pre-reservation recovery (ADR 0096 addition, 2026-12-23): a registered boot whose Start was
//! refused, or whose actor died, before any reservation committed is released only by
//! atomically cancelling its durable, unused reservation permission. The actor's reply is never
//! the proof; a delayed reservation for the cancelled boot loses and is charged nothing.
#![forbid(unsafe_code)]

use super::*;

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
}

impl ActorRpc for Refusing {
    fn call(
        &self,
        _: Verb,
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
    let clock = Arc::new(PairedClock::open(Box::new(KernelClock)).unwrap());
    let server = Arc::clone(&fx.server);
    ActorBackendProxy::new(
        Arc::new(rpc),
        Arc::new(UnissuedGrants),
        (server.clone(), server),
        Arc::new(UnsettledStorage),
        clock,
    )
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
