//! Protected, bounded startup readback of the v2 release journal (F-3f; spec §2 "reconcile").
//!
//! Runs inside the release gate's open transaction, under held DB custody, before the gate
//! answers anything. It bounds the journals, requires the current receipt pair to be complete,
//! distinct and bound to one consumed preparation (the schema already enforces ordered original
//! event times and nonzero ids), and allows at most one unsettled activation intent. An
//! unsettled intent from an earlier process is never revived: startup moves it to
//! `inverse_pending`, alongside the v1 pending-inverse obligation the gate latches for every
//! historic `active` row, so the release starts closed and the inverse is owed. Nothing here
//! deletes a nonce, a preparation or a charge, and no closed F-1 token is reopened. Any
//! inconsistency refuses the open, so TEST stays closed.
#![forbid(unsafe_code)]

use anyhow::{Result, bail, ensure};
use rusqlite::Connection;

const PREPARATIONS_MAX: i64 = 4_096;
const NONCES_MAX: i64 = 65_536;
const INTENTS_MAX: i64 = 4_096;

/// Validates the journal and reopens any unsettled intent as an owed inverse; returns how
/// many it reopened.
pub(super) fn startup(tx: &Connection) -> Result<usize> {
    let count = |sql: &str| -> Result<i64> { Ok(tx.query_row(sql, [], |r| r.get(0))?) };
    ensure!(
        count("SELECT count(*) FROM release_preparation_v2")? <= PREPARATIONS_MAX
            && count("SELECT count(*) FROM release_nonce_use_v2")? <= NONCES_MAX
            && count("SELECT count(*) FROM release_activation_intent_v2")? <= INTENTS_MAX,
        "release journal exceeds its bound"
    );
    receipt_pair(tx)?;
    let mut stmt = tx.prepare(
        "SELECT activation_digest FROM release_activation_intent_v2
         WHERE phase<>'restored' ORDER BY activation_digest LIMIT 2",
    )?;
    let unsettled = stmt
        .query_map([], |r| r.get::<_, [u8; 32]>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    ensure!(
        unsettled.len() <= 1,
        "more than one unsettled release transaction"
    );
    for digest in &unsettled {
        super::inverse::pending(tx, *digest)?;
    }
    Ok(unsettled.len())
}

/// The current pair, complete and bound to one consumed preparation, or none at all.
fn receipt_pair(tx: &Connection) -> Result<Option<([u8; 16], [u8; 16])>> {
    let total: i64 = tx.query_row("SELECT count(*) FROM release_receipt_v2", [], |r| r.get(0))?;
    let mut stmt = tx.prepare(
        "SELECT r.key, r.receipt_id, p.nonce FROM release_receipt_v2 r
         JOIN release_preparation_v2 p ON p.nonce=r.preparation_nonce
         ORDER BY r.key LIMIT 3",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, [u8; 16]>(1)?,
                r.get::<_, [u8; 32]>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    ensure!(
        usize::try_from(total)? == rows.len(),
        "unbound release receipt"
    );
    match rows.as_slice() {
        [] => Ok(None),
        [(k2, id2, n2), (k3, id3, n3)]
            if k2 == "lh02" && k3 == "lh03" && n2 == n3 && id2 != id3 =>
        {
            Ok(Some((*id2, *id3)))
        }
        _ => bail!("release receipt pair is incomplete"),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            inverse::{
                commit_intent, published,
                tests::{db, provenance, release},
            },
            release_store::{self, Phase},
        },
        *,
    };

    #[test]
    fn startup_reopens_an_unsettled_release_as_an_owed_inverse_and_keeps_its_nonce() {
        let (_dir, db) = db();
        assert_eq!(startup(&db).unwrap(), 0);
        assert_eq!(receipt_pair(&db).unwrap(), None);
        release_store::record_provenance(&db, &provenance(1), 1_000, 500).unwrap();
        let c = release(1, (3, 4), 40);
        assert!(commit_intent(&db, &c, 1_100).unwrap());
        published(&db, &c).unwrap();
        assert_eq!(startup(&db).unwrap(), 1);
        assert_eq!(receipt_pair(&db).unwrap(), Some(([3; 16], [4; 16])));
        let phase = release_store::load_phase(&db, c.activation_digest).unwrap();
        assert_eq!(phase, Some(Phase::InversePending));
        // A second restart is idempotent and the spent nonce stays spent.
        assert_eq!(startup(&db).unwrap(), 1);
        assert!(!commit_intent(&db, &c, 1_200).unwrap());
    }

    #[test]
    fn half_or_unbound_receipt_pairs_refuse_the_open() {
        let (_dir, db) = db();
        release_store::record_provenance(&db, &provenance(1), 1_000, 500).unwrap();
        db.execute("DELETE FROM release_receipt_v2 WHERE key='lh03'", [])
            .unwrap();
        assert!(startup(&db).is_err());
    }

    #[test]
    fn two_unsettled_intents_refuse_the_open() {
        let (_dir, db) = db();
        release_store::record_provenance(&db, &provenance(1), 1_000, 500).unwrap();
        assert!(commit_intent(&db, &release(1, (3, 4), 40), 1_100).unwrap());
        // Forge a rival row behind the journal's back: startup must not pick one.
        db.execute(
            "INSERT INTO release_nonce_use_v2 VALUES(?1,'activate',?2,NULL,1)",
            rusqlite::params![[41_u8; 32], [1_u8; 16]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO release_activation_intent_v2
             SELECT ?1,transaction_id,?2,preimage_kind,preimage_digest,prior_binding_digest,
                    invocation_id,boot_id,incarnation,lh02_receipt,lh03_receipt,'published'
             FROM release_activation_intent_v2 LIMIT 1",
            rusqlite::params![[99_u8; 32], [41_u8; 32]],
        )
        .unwrap();
        assert!(startup(&db).is_err());
    }
}
