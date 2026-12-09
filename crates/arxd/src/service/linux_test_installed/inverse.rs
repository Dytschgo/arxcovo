//! Durable activation and inverse phases of the live release (F-3f; spec §2 "inverse").
//!
//! The release gate journals every activation in `release_activation_intent_v2` inside the same
//! transactions that already carry its v1 rows, so the phase can never disagree with the
//! committed release: the nonce spend and `intent -> committed` commit with the `active` row,
//! `published` follows only a checked publication and readback, every latched inverse obligation
//! (activation rollback, signed revoke, witness or authoritative loss) moves the intent to
//! `inverse_pending` in the obligation's own transaction, and only the verified drain plus
//! preimage restoration that revokes the v1 row reaches `inverse_drained -> restored`. A
//! transaction that is not qualified through a consumed v2 preparation (historic rows held at
//! migration, in-process fixtures) only spends its nonce. Every step is a compare-and-set, so
//! a replay after a crash is idempotent and a phase never moves backwards; the serialized
//! inverse worker (`runtime::run_internal_inverse_locked`) drives the obligation.
//!
//! A tracked intent journals the exact inactive public preimage observed by the held-parent
//! reader (absence, or the disabled file's bytes, SHA-256, mode, owner and parent/leaf
//! identity) with its commitment; `restored` requires the live file to still be exactly that
//! preimage, so a swapped, rewritten or foreign file keeps the obligation (`unconfirmed`).
#![forbid(unsafe_code)]

use super::{
    release::ActiveRelease,
    release_store::{self, ActivationIntent, Consumed, Phase, PublicPreimage},
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

/// The v2 receipt pair recorded under the consumed preparation of `transaction`.
fn paired_receipts(tx: &Connection, transaction: [u8; 16]) -> Result<Option<([u8; 16], [u8; 16])>> {
    let id = |key: &str| -> Result<Option<[u8; 16]>> {
        Ok(tx
            .query_row(
                "SELECT r.receipt_id FROM release_receipt_v2 r
                 JOIN release_preparation_v2 p ON p.nonce=r.preparation_nonce
                 WHERE p.transaction_id=?1 AND r.key=?2",
                params![transaction, key],
                |r| r.get(0),
            )
            .optional()?)
    };
    Ok(id("lh02")?.zip(id("lh03")?))
}

/// Spends the activation nonce with the commitment; `true` only for a fresh nonce. A
/// transaction qualified through a consumed preparation journals its intent with exactly the
/// paired receipt ids the signed record names and commits it; other receipts refuse.
pub(super) fn commit_intent(tx: &Connection, c: &ActiveRelease, now_utc_ms: i64) -> Result<bool> {
    let b = &c.bindings;
    let (nonce, transaction) = (*b.release_nonce.as_bytes(), *b.transaction_id.as_bytes());
    let digest = c.activation_digest;
    let Some(receipts) = paired_receipts(tx, transaction)? else {
        let spent = release_store::spend_nonce(
            tx,
            nonce,
            "activate",
            transaction,
            Some(digest),
            now_utc_ms,
        )?;
        return Ok(spent == Consumed::Fresh);
    };
    // A tracked transaction must carry the exact inactive public preimage it observed.
    let Some(public) = c.public.as_ref() else {
        return Ok(false);
    };
    if receipts != (*b.lh02_receipt_id.as_bytes(), *b.lh03_receipt_id.as_bytes()) {
        return Ok(false);
    }
    let intent = ActivationIntent {
        activation_digest: digest,
        transaction_id: transaction,
        nonce,
        // The inactive public file the inverse must find unchanged: absence or its exact bytes.
        preimage: public.kind(),
        // The effective closed selection binding the inverse restores.
        prior_binding_digest: c.preimage_digest,
        invocation_id: *b.service_invocation_id.as_bytes(),
        boot_id: *b.host_boot_id.as_bytes(),
        incarnation: i64::try_from(c.incarnation)?,
        receipts,
    };
    if release_store::journal_activation(tx, &intent, now_utc_ms)? == Consumed::Replayed {
        return Ok(false);
    }
    release_store::journal_public_preimage(tx, digest, public)?;
    ensure!(
        release_store::advance_phase(tx, digest, Phase::Intent, Phase::Committed)?,
        "activation intent did not commit"
    );
    Ok(true)
}

/// After checked publication and readback: `committed -> published`.
pub(super) fn published(db: &Connection, c: &ActiveRelease) -> Result<()> {
    advance(
        db,
        c.activation_digest,
        &[Phase::Committed],
        Phase::Published,
    )
}

/// An inverse obligation was latched for `digest`: any unsettled phase -> `inverse_pending`.
pub(super) fn pending(tx: &Connection, digest: [u8; 32]) -> Result<()> {
    let from = [
        Phase::Intent,
        Phase::Committed,
        Phase::Published,
        Phase::Unconfirmed,
    ];
    advance(tx, digest, &from, Phase::InversePending)
}

/// Verified drain and exact preimage restoration: `inverse_pending -> inverse_drained ->
/// restored`, in the transaction that revokes the v1 row. A journaled public preimage must equal
/// the `observed` live file exactly (absence, or the same bytes, mode, owner and parent/leaf
/// identity); an unobserved, changed or foreign file refuses and keeps the obligation.
pub(super) fn restored(
    tx: &Connection,
    digest: [u8; 32],
    observed: Option<&PublicPreimage>,
) -> Result<()> {
    if release_store::load_phase(tx, digest)? == Some(Phase::Restored) {
        return Ok(());
    }
    if let Some(journaled) = release_store::load_public_preimage(tx, digest)? {
        ensure!(
            observed == Some(&journaled),
            "public selection is not the journaled inactive preimage"
        );
    }
    advance(tx, digest, &[Phase::InversePending], Phase::InverseDrained)?;
    advance(tx, digest, &[Phase::InverseDrained], Phase::Restored)
}

/// Compare-and-set from one of `from` to `to`; an untracked digest or a replay already at
/// `to` is a no-op, any other phase refuses.
fn advance(db: &Connection, digest: [u8; 32], from: &[Phase], to: Phase) -> Result<()> {
    let Some(now) = release_store::load_phase(db, digest)? else {
        return Ok(());
    };
    if now == to {
        return Ok(());
    }
    ensure!(
        from.contains(&now) && release_store::advance_phase(db, digest, now, to)?,
        "release phase {} cannot become {}",
        now.name(),
        to.name()
    );
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::service::owner_cli::linux_test::Bindings;
    use release_store::{Preparation, Provenance, Receipt};

    pub(in super::super) fn db() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let db = Connection::open(dir.path().join("release.sqlite3")).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
        )
        .unwrap();
        release_store::migrate(&db).unwrap();
        (dir, db)
    }

    fn receipt(id: u8, seccomp: Option<[u8; 32]>) -> Receipt {
        Receipt {
            id: [id; 16],
            source_revision: [5; 32],
            elf_digest: [6; 32],
            invocation_id: [7; 16],
            boot_id: [8; 16],
            enrollment_generation: 1,
            golden_generation: [9; 16],
            asset_generation: [10; 32],
            identities: [11; 32],
            seccomp_digest: seccomp,
            observed: (1_000, 500),
            expires: (2_000, 1_500),
        }
    }

    /// A staged preparation for transaction `n` with its receipt pair.
    pub(in super::super) fn provenance(n: u8) -> Provenance {
        Provenance {
            preparation: Preparation {
                nonce: [n; 32],
                transaction_id: [n; 16],
                deployment_id: [2; 16],
                release_digest: [3; 32],
                candidate_digest: [4; 32],
                invocation_id: [7; 16],
                boot_id: [8; 16],
                deadline_utc_ms: 10_000,
                deadline_monotonic_ms: 10_000,
            },
            lh02: receipt(
                n.wrapping_mul(2) | 1,
                Some(super::super::release::LH02_SECCOMP_DIGEST),
            ),
            lh03: receipt(n.wrapping_mul(2).wrapping_add(2), None),
        }
    }

    fn hex<const N: usize>(b: u8) -> crate::service::owner_cli::linux_test::NonzeroHex<N> {
        hex::encode([b; N]).parse().unwrap()
    }

    pub(in super::super) fn absent() -> PublicPreimage {
        PublicPreimage {
            parent: [7, 70],
            file: None,
        }
    }

    pub(in super::super) fn release(n: u8, receipts: (u8, u8), nonce: u8) -> ActiveRelease {
        ActiveRelease {
            public: Some(absent()),
            incarnation: 3,
            activation_digest: [n.wrapping_add(100); 32],
            preimage_digest: [12; 32],
            enrollment_generation: 1,
            bindings: Bindings {
                transaction_id: hex(n),
                deployment_id: hex(2),
                candidate_digest: hex(4),
                policy_clearance_digest: hex(13),
                running_elf_digest: hex(6),
                host_boot_id: hex(8),
                service_invocation_id: hex(7),
                principal: "owner".to_owned(),
                uid: 1_000,
                gid: 1_000,
                lh02_receipt_id: hex(receipts.0),
                lh03_receipt_id: hex(receipts.1),
                expires_utc_ms: 2_000,
                expires_monotonic_ms: 1_500,
                release_nonce: hex(nonce),
            },
        }
    }

    fn phase(db: &Connection, c: &ActiveRelease) -> Option<Phase> {
        release_store::load_phase(db, c.activation_digest).unwrap()
    }

    #[test]
    fn qualified_activation_walks_every_phase_once_and_replays_idempotently() {
        let (_dir, db) = db();
        release_store::reserve_and_record(&db, &provenance(1), 1_000, 500).unwrap();
        let c = release(1, (3, 4), 40);
        assert!(commit_intent(&db, &c, 1_100).unwrap());
        assert_eq!(phase(&db, &c), Some(Phase::Committed));
        // The nonce is spent: a replay is refused, never a second intent.
        assert!(!commit_intent(&db, &c, 1_101).unwrap());
        published(&db, &c).unwrap();
        published(&db, &c).unwrap();
        assert_eq!(phase(&db, &c), Some(Phase::Published));
        // Restoration before the obligation is latched refuses: no skipped drain.
        assert!(restored(&db, c.activation_digest, Some(&absent())).is_err());
        pending(&db, c.activation_digest).unwrap();
        pending(&db, c.activation_digest).unwrap();
        assert_eq!(phase(&db, &c), Some(Phase::InversePending));
        // A pending inverse never publishes again.
        assert!(published(&db, &c).is_err());
        restored(&db, c.activation_digest, Some(&absent())).unwrap();
        restored(&db, c.activation_digest, Some(&absent())).unwrap();
        assert_eq!(phase(&db, &c), Some(Phase::Restored));
        assert!(
            pending(&db, c.activation_digest).is_err(),
            "restored is terminal"
        );
    }

    #[test]
    fn activation_naming_other_receipts_or_rivalling_an_unsettled_one_refuses() {
        let (_dir, db) = db();
        release_store::reserve_and_record(&db, &provenance(1), 1_000, 500).unwrap();
        assert!(!commit_intent(&db, &release(1, (3, 9), 41), 1_100).unwrap());
        assert!(commit_intent(&db, &release(1, (3, 4), 42), 1_100).unwrap());
        // A second transaction while the first is unsettled cannot journal.
        let mut rival = release(1, (3, 4), 43);
        rival.activation_digest = [77; 32];
        assert!(commit_intent(&db, &rival, 1_100).is_err());
    }

    #[test]
    fn untracked_transactions_only_spend_their_nonce() {
        let (_dir, db) = db();
        let c = release(5, (1, 2), 44);
        assert!(commit_intent(&db, &c, 1_100).unwrap());
        assert!(!commit_intent(&db, &c, 1_100).unwrap(), "nonce spent once");
        assert_eq!(phase(&db, &c), None);
        published(&db, &c).unwrap();
        pending(&db, c.activation_digest).unwrap();
        restored(&db, c.activation_digest, Some(&absent())).unwrap();
        assert_eq!(phase(&db, &c), None);
    }

    #[test]
    fn requalification_needs_a_fresh_preparation_and_a_settled_release() {
        let (_dir, db) = db();
        let p = provenance(1);
        release_store::reserve_and_record(&db, &p, 1_000, 500).unwrap();
        assert!(
            release_store::reserve_and_record(&db, &p, 1_001, 501).is_err(),
            "one use"
        );
        let c = release(1, (3, 4), 45);
        assert!(commit_intent(&db, &c, 1_100).unwrap());
        assert!(release_store::reserve_and_record(&db, &provenance(2), 900, 450).is_err());
        pending(&db, c.activation_digest).unwrap();
        restored(&db, c.activation_digest, Some(&absent())).unwrap();
        release_store::reserve_and_record(&db, &provenance(2), 950, 470).unwrap();
        // Expired preparations refuse; the deadline at equality is expired.
        assert!(release_store::reserve_and_record(&db, &provenance(3), 10_000, 700).is_err());
    }
    /// P6: a disabled public file is journaled with its exact bytes, SHA-256, mode, owner and
    /// parent/leaf identity; only that unchanged file lets the inverse reach `restored`.
    #[test]
    fn disabled_preimage_is_journaled_exactly_and_must_be_unchanged_to_restore() {
        use sha2::{Digest, Sha256};
        let (_dir, db) = db();
        release_store::reserve_and_record(&db, &provenance(1), 1_000, 500).unwrap();
        let bytes = br#"{"version":1,"enabled":false}"#.to_vec();
        let file = release_store::DisabledFile {
            sha256: Sha256::digest(&bytes).into(),
            bytes,
            mode: 0o100_600,
            uid: 0,
            gid: 0,
            leaf: [7, 71],
        };
        let disabled = PublicPreimage {
            parent: [7, 70],
            file: Some(file.clone()),
        };
        let mut untracked = release(1, (3, 4), 46);
        untracked.public = None;
        assert!(
            !commit_intent(&db, &untracked, 1_100).unwrap(),
            "a tracked activation without an observed preimage refuses"
        );
        let mut c = release(1, (3, 4), 47);
        c.public = Some(disabled.clone());
        let d = c.activation_digest;
        assert!(commit_intent(&db, &c, 1_100).unwrap());
        assert_eq!(
            release_store::load_public_preimage(&db, d).unwrap(),
            Some(disabled.clone())
        );
        let (kind, sha): (String, [u8; 32]) = db
            .query_row(
                "SELECT preimage_kind, preimage_digest FROM release_activation_intent_v2
                 WHERE activation_digest=?1",
                [d],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((kind.as_str(), sha), ("disabled", file.sha256));
        pending(&db, d).unwrap();
        let with = |f: release_store::DisabledFile| PublicPreimage {
            parent: [7, 70],
            file: Some(f),
        };
        let mut rewritten = file.clone();
        rewritten.bytes.push(b' ');
        let mut swapped = file.clone();
        swapped.leaf = [7, 72];
        let mut chmod = file.clone();
        chmod.mode = 0o100_644;
        let moved = PublicPreimage {
            parent: [7, 99],
            file: Some(file),
        };
        for observed in [
            None,
            Some(absent()),
            Some(with(rewritten)),
            Some(with(swapped)),
            Some(with(chmod)),
            Some(moved),
        ] {
            assert!(restored(&db, d, observed.as_ref()).is_err());
            assert_eq!(
                release_store::load_phase(&db, d).unwrap(),
                Some(Phase::InversePending)
            );
        }
        restored(&db, d, Some(&disabled)).unwrap();
        assert_eq!(
            release_store::load_phase(&db, d).unwrap(),
            Some(Phase::Restored)
        );
    }
}
