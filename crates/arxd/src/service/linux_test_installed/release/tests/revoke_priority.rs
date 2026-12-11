//! Revoke priority: a revoke queued behind a held `ReleaseCommitGuard` linearizes before the
//! holder (or anyone else) re-acquires the gate, and every exit of a revoke wakes waiters.
#![forbid(unsafe_code)]

mod withdrawal;

use super::super::{
    LiveReleaseProof, LiveWitnesses, ReceiptRecord, ReleaseDenial, ReleaseGate,
    selection_preimage_digest,
};
use super::{T5, act, bounded, cfm, clk, kp, qok, recs, rev, sign_rec, smp, wit};
use crate::service::linux_test_installed::grants::{EffectGrant, GrantKind, GrantRequest};
use crate::service::{
    application::tests::private_temp,
    linux_test_installed::{InstalledLinuxSelection, IntakeBinding},
    linux_test_vm_enrollment::tests::{GID, PRINCIPAL, UID},
    owner_cli::linux_test::{Outcome, SignedRecord},
};
use anyhow::{Result, anyhow, ensure};
use ring::signature::Ed25519KeyPair;
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};

const ROUNDS: u8 = 50;

/// One qualified, active release and the strict binding authenticated against it.
struct Live {
    gate: ReleaseGate,
    sel: InstalledLinuxSelection,
    w: LiveWitnesses,
    key: Ed25519KeyPair,
    receipts: (ReceiptRecord, ReceiptRecord),
    bind: IntakeBinding,
    digest: [u8; 32],
}

impl Live {
    fn open(dir: &Path, seed: u8) -> Result<Self> {
        let (key, pubkey) = kp(seed);
        let w = wit(pubkey, selection_preimage_digest(None), seed);
        let receipts = recs(&w, seed.wrapping_add(1));
        let sel = InstalledLinuxSelection::default();
        sel.bind_client(&UID.to_string())?;
        let gate = ReleaseGate::open(dir)?;
        let (digest, bind) = activate(&gate, &sel, &w, &receipts, &key, 1)?;
        Ok(Self {
            gate,
            sel,
            w,
            key,
            receipts,
            bind,
            digest,
        })
    }

    fn clone_grant(&self) -> Result<EffectGrant> {
        let held = self
            .gate
            .check_and_hold_live(&self.sel, &self.bind, Some(self.digest), |_| smp(&self.w))
            .map_err(|error| anyhow!("{error:?}"))?;
        self.gate
            .grants
            .issue_held(
                &held,
                GrantRequest {
                    boot: [1; 16],
                    operation: [2; 16],
                    kind: GrantKind::Clone,
                    activation_digest: self.digest,
                    by_mono_ms: u64::MAX,
                    receipts_expire_mono_ms: u64::MAX,
                },
                super::NOW_MONO,
            )
            .ok_or_else(|| anyhow!("clone grant refused"))
    }

    fn sign(&self, nonce: u8, revoke: Option<[u8; 32]>) -> SignedRecord {
        let (r2, r3) = &self.receipts;
        sign_rec(&self.key, &self.w, (r2, r3), nonce, revoke)
    }

    fn reactivate(&mut self, nonce: u8) -> Result<()> {
        let (gate, sel, w) = (&self.gate, &self.sel, &self.w);
        (self.digest, self.bind) = activate(gate, sel, w, &self.receipts, &self.key, nonce)?;
        Ok(())
    }

    fn hold_proof(&self) -> std::result::Result<LiveReleaseProof, ReleaseDenial> {
        self.gate
            .check_and_hold_live(&self.sel, &self.bind, Some(self.digest), |_| smp(&self.w))
            .map(|guard| guard.proof)
    }
}

/// Re-qualify (turning the incarnation over), activate a fresh record and authenticate again.
fn activate(
    gate: &ReleaseGate,
    sel: &InstalledLinuxSelection,
    w: &LiveWitnesses,
    (r2, r3): &(ReceiptRecord, ReceiptRecord),
    key: &Ed25519KeyPair,
    nonce: u8,
) -> Result<([u8; 32], IntakeBinding)> {
    let inc = qok(gate, sel, sel.snapshot().incarnation, (r2, r3), w)?;
    let rec = sign_rec(key, w, (r2, r3), nonce, None);
    ensure!(
        act(gate, sel, &rec, inc, w) == Outcome::Active,
        "activation refused"
    );
    let bind = sel.read().authenticate(Some((UID, GID)), PRINCIPAL)?;
    Ok((Sha256::digest(rec.payload()).into(), bind))
}

/// Spin until `n` revokes announced themselves, then give them time to park on the gate lock.
fn await_queued(gate: &ReleaseGate, n: usize) -> Result<()> {
    let deadline = Instant::now() + T5;
    while gate.revokes.queued() != n {
        ensure!(Instant::now() < deadline, "revoke never queued");
        thread::yield_now();
    }
    thread::sleep(Duration::from_millis(5));
    Ok(())
}

#[test]
fn signed_revoke_retires_the_clone_grant_before_returning_the_inverse() -> Result<()> {
    let dir = private_temp();
    let live = Live::open(dir.path(), 0x68)?;
    let grant = live.clone_grant()?;
    let registry = &live.gate.grants;
    let now = super::NOW_MONO;
    let revoke = live.sign(2, Some(live.digest));
    let result = live
        .gate
        .revoke(&live.sel, &revoke, |_| (live.w.clone(), clk(), true));
    assert_eq!(
        result.needs_inverse.map(|inverse| inverse.digest),
        Some(live.digest)
    );
    assert!(!registry.admits(&grant, now));
    Ok(())
}

#[test]
fn queued_revoke_beats_an_immediate_reacquire() -> Result<()> {
    bounded(
        "revoke_priority::queued_revoke_beats_an_immediate_reacquire",
        valid_revoke_rounds,
    )
}

/// Each round holds the live release, queues a valid revoke behind it, then releases and
/// re-acquires at once on the same thread (the delivery fence's `deliver` -> `commit` gap). The
/// revoke always runs first and no post-revoke guard is ever granted.
fn valid_revoke_rounds() -> Result<()> {
    let dir = private_temp();
    let mut live = Live::open(dir.path(), 0x6C)?;
    let pre = selection_preimage_digest(None);
    for round in 0..ROUNDS {
        if round > 0 {
            live.reactivate(2 * round + 1)?;
        }
        let revoke = live.sign(2 * round + 2, Some(live.digest));
        let held = live
            .gate
            .check_and_hold_live(&live.sel, &live.bind, Some(live.digest), |_| smp(&live.w))
            .map_err(|e| anyhow!("round {round}: {e:?}"))?;
        let (revoked, after) = thread::scope(|scope| -> Result<_> {
            let revoking = scope.spawn(|| rev(&live.gate, &live.sel, &revoke, &live.w));
            await_queued(&live.gate, 1)?;
            drop(held);
            let after = live.hold_proof();
            Ok((revoking.join().expect("join revoke"), after))
        })?;
        assert_eq!(
            after,
            Err(ReleaseDenial::Closed),
            "round {round}: false readiness"
        );
        let pending = revoked.needs_inverse.map(|p| p.digest);
        assert_eq!(
            (revoked.outcome, pending),
            (Outcome::Unconfirmed, Some(live.digest))
        );
        assert_eq!(live.gate.revokes.queued(), 0);
        let done = cfm(live.digest, pre, true, clk().utc_ms + u64::from(round));
        assert!(live.gate.confirm_inverse_complete(&live.sel, None, &done)?);
    }
    Ok(())
}

#[test]
fn refused_revoke_wakes_waiting_holders() -> Result<()> {
    bounded(
        "revoke_priority::refused_revoke_wakes_waiting_holders",
        refused_revoke_rounds,
    )
}

/// A refused revoke queued behind the held guard retires its turn and wakes every waiting holder;
/// the release stays live and the gate never closes.
fn refused_revoke_rounds() -> Result<()> {
    let dir = private_temp();
    let live = Live::open(dir.path(), 0x7C)?;
    let unknown = live.sign(0x02, Some([0xEE; 32]));
    let proof = live.hold_proof().map_err(|e| anyhow!("{e:?}"))?;
    for round in 0..ROUNDS {
        let held = live
            .gate
            .check_and_hold_live(&live.sel, &live.bind, Some(live.digest), |_| smp(&live.w))
            .map_err(|e| anyhow!("round {round}: {e:?}"))?;
        let (refused, waiter, after) = thread::scope(|scope| -> Result<_> {
            let revoking = scope.spawn(|| rev(&live.gate, &live.sel, &unknown, &live.w));
            await_queued(&live.gate, 1)?;
            let waiter = scope.spawn(|| live.hold_proof());
            thread::sleep(Duration::from_millis(2));
            drop(held);
            let after = live.hold_proof();
            let refused = revoking.join().expect("join revoke");
            Ok((refused, waiter.join().expect("join waiter"), after))
        })?;
        assert_eq!(refused.outcome, Outcome::Refused, "round {round}");
        assert_eq!((waiter, after), (Ok(proof), Ok(proof)), "round {round}");
        assert_eq!(live.gate.revokes.queued(), 0);
    }
    assert!(!live.gate.is_closed() && live.gate.pending_inverse().is_none());
    Ok(())
}

#[test]
fn panicking_revoke_retires_its_turn() -> Result<()> {
    bounded(
        "revoke_priority::panicking_revoke_retires_its_turn",
        panicking_revoke,
    )
}

/// A revoke that unwinds while holding the gate still retires its turn on the poisoned lock, and
/// waiting holders wake and fail closed instead of hanging.
fn panicking_revoke() -> Result<()> {
    let dir = private_temp();
    let live = Live::open(dir.path(), 0x5C)?;
    let revoke = live.sign(0x02, Some(live.digest));
    let held = live
        .gate
        .check_and_hold_live(&live.sel, &live.bind, None, |_| smp(&live.w));
    let held = held.map_err(|e| anyhow!("{e:?}"))?;
    let (unwound, waiter, after) = thread::scope(|scope| -> Result<_> {
        let revoking = scope.spawn(|| {
            live.gate
                .revoke(&live.sel, &revoke, |_| panic!("revoke sample unwinds"))
        });
        await_queued(&live.gate, 1)?;
        let waiter = scope.spawn(|| live.hold_proof());
        thread::sleep(Duration::from_millis(2));
        drop(held);
        let after = live.hold_proof();
        Ok((
            revoking.join().is_err(),
            waiter.join().expect("join waiter"),
            after,
        ))
    })?;
    assert!(unwound, "the revoke unwound");
    assert_eq!(live.gate.revokes.queued(), 0);
    assert_eq!(
        (waiter, after),
        (Err(ReleaseDenial::Closed), Err(ReleaseDenial::Closed))
    );
    Ok(())
}
